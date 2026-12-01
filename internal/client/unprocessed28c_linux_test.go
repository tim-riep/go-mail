//go:build linux

package client_test

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/tim-riep/go-mail/internal/client"
	"github.com/tim-riep/go-mail/internal/store"
	"github.com/tim-riep/go-mail/internal/testenv"
	"github.com/tim-riep/go-mail/internal/translog"
)

// fanotify(7), as package syscall has no wrappers for it.
const (
	fanCloexec      = 0x1
	fanNonblock     = 0x2
	fanClassContent = 0x4
	fanMarkAdd      = 0x1
	fanAccessPerm   = 0x20000
	fanAllow        = 0x1
	fanEventSize    = 24 // struct fanotify_event_metadata
	atFDCWD         = -100
)

// appendFlags are the flags of the file descriptor that fanotify opens
// for each event (event_f_flags): growOnRead appends its byte through it.
const appendFlags = syscall.O_WRONLY | syscall.O_APPEND | syscall.O_LARGEFILE | syscall.O_CLOEXEC

// growWatchdog is the time after which a grower closes its group, so
// that a read held by an event nobody answers (a fault in serve, for
// example) goes on, and the test fails, instead of hanging until the
// timeout of go test (review 28C2, N1).
const growWatchdog = time.Minute

// errGrowWatchdog: the watchdog of a grower closed its group.
var errGrowWatchdog = errors.New("no read of the file was answered in time; the watchdog closed the fanotify group")

// grower makes a file one byte longer before this process first reads
// it.
type grower struct {
	events *os.File    // the fanotify group, nonblocking
	pid    int         // this process
	done   chan error  // the outcome of the append, once (report)
	timer  *time.Timer // the watchdog
}

// errNoFanotify: the system has no fanotify permission events for this
// process (fanotifyError).
var errNoFanotify = errors.New("no fanotify permission events here")

// fanotifyError returns the error of the call op of fanotify(7) that
// failed with errno. Only EPERM (no CAP_SYS_ADMIN), EINVAL (a kernel
// without CONFIG_FANOTIFY_ACCESS_PERMISSIONS, or a file system without
// permission events) and ENOSYS (no fanotify) say that this system has
// none (errNoFanotify: the test is skipped with the reason); any other
// errno, such as EBADF, EFAULT or ENOENT of a wrong call, is an error of
// the test (review 28C2). A wrong call that gives EINVAL is skipped all
// the same; growOnRead passes fixed flags.
func fanotifyError(op string, errno syscall.Errno) error {
	switch errno {
	case syscall.EPERM, syscall.EINVAL, syscall.ENOSYS:
		return fmt.Errorf("%w: %s: %w", errNoFanotify, op, errno)
	}
	return fmt.Errorf("%s: %w", op, errno)
}

// growOnRead puts a sparse regular file of store.MaxMailFile bytes at
// path and makes it one byte longer within the first read(2) of it by
// this process, after the reader's fstat and before the read gets any
// byte: a fanotify permission event (FAN_ACCESS_PERM) holds that read
// until the byte is appended through the event's file descriptor and the
// read is allowed. So the reader always sees the file grow beyond the
// size its fstat gave; there is no race with the reader, whatever the
// load and GOMAXPROCS. The group allows every other read unchanged,
// also the reads of other processes; close ends it, and so do the end of
// t and the watchdog after growWatchdog.
func growOnRead(t testing.TB, path string) (*grower, error) {
	return newGrower(t, path, appendFlags, growWatchdog, true)
}

// newGrower is growOnRead with the flags of the file descriptor of each
// event, the watchdog after d and, with serve false, no answer to any
// event (the tests of the grower).
func newGrower(t testing.TB, path string, flags int, d time.Duration, serve bool) (*grower, error) {
	fh, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	err = fh.Truncate(store.MaxMailFile)
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	fd, _, errno := syscall.Syscall(syscall.SYS_FANOTIFY_INIT, fanCloexec|fanNonblock|fanClassContent, uintptr(flags), 0)
	if errno != 0 {
		return nil, fanotifyError("fanotify_init", errno)
	}
	if err := fanotifyMark(int(fd), path, fanAccessPerm); err != nil {
		syscall.Close(int(fd))
		return nil, err
	}
	g := &grower{events: os.NewFile(fd, "fanotify"), pid: os.Getpid(), done: make(chan error, 1)}
	events := g.events
	g.timer = time.AfterFunc(d, func() {
		g.report(errGrowWatchdog)
		events.Close() // the kernel allows the reads held
	})
	t.Cleanup(g.close)
	if serve {
		go g.serve()
	}
	return g, nil
}

// fanotifyMark adds mask to the marks of group fd on path. On a 32-bit
// system the 64-bit mask takes two arguments, in the order of its bytes
// in memory.
func fanotifyMark(fd int, path string, mask uint64) error {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return fmt.Errorf("fanotify_mark: path %q: %v", path, err)
	}
	at := atFDCWD
	var errno syscall.Errno
	if unsafe.Sizeof(uintptr(0)) == 8 {
		_, _, errno = syscall.Syscall6(syscall.SYS_FANOTIFY_MARK, uintptr(fd), fanMarkAdd, uintptr(mask),
			uintptr(at), uintptr(unsafe.Pointer(p)), 0)
	} else {
		lo, hi := uintptr(uint32(mask)), uintptr(uint32(mask>>32))
		if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
			lo, hi = hi, lo
		}
		_, _, errno = syscall.Syscall6(syscall.SYS_FANOTIFY_MARK, uintptr(fd), fanMarkAdd, lo, hi,
			uintptr(at), uintptr(unsafe.Pointer(p)))
	}
	if errno != 0 {
		return fanotifyError("fanotify_mark", errno)
	}
	return nil
}

// serve answers the permission events of g, every one with FAN_ALLOW:
// the first one of this process (the pid of the event) after the byte is
// appended, every other one unchanged. It reports the outcome of the
// append, an error of the append or of its answer included, or the error
// that ends it before. It ends when g is closed.
func (g *grower) serve() {
	buf := make([]byte, 4096)
	first := true
	for {
		n, err := g.events.Read(buf)
		if err != nil {
			if first {
				g.report(err)
			}
			return
		}
		for b := buf[:n]; len(b) >= fanEventSize; {
			size := binary.NativeEndian.Uint32(b)
			fd := int32(binary.NativeEndian.Uint32(b[16:]))
			pid := int32(binary.NativeEndian.Uint32(b[20:]))
			if size < fanEventSize || int(size) > len(b) {
				break
			}
			b = b[size:]
			if fd < 0 {
				continue // overflow: no read is held
			}
			grow := first && int(pid) == g.pid
			var werr error
			if grow {
				if _, err := syscall.Write(int(fd), []byte{0}); err != nil {
					werr = fmt.Errorf("append: %w", err)
				}
			}
			syscall.Close(int(fd))
			resp := make([]byte, 8) // struct fanotify_response
			binary.NativeEndian.PutUint32(resp, uint32(fd))
			binary.NativeEndian.PutUint32(resp[4:], fanAllow)
			if _, err := g.events.Write(resp); err != nil && werr == nil {
				werr = fmt.Errorf("answer: %w", err)
			}
			if grow {
				first = false
				g.report(werr)
			}
		}
	}
}

// report notes err as the outcome of g, unless an outcome waits already.
func (g *grower) report(err error) {
	select {
	case g.done <- err:
	default:
	}
}

// close ends the group and its watchdog: a read held meanwhile is
// allowed by the kernel. It may be called more than once.
func (g *grower) close() {
	g.timer.Stop()
	g.events.Close()
}

// wait waits for the outcome of the append of g, then ends the group. An
// error of the append or of its answer fails t, and so does the watchdog
// (errGrowWatchdog), also when the file was not read.
func (g *grower) wait(t *testing.T) {
	t.Helper()
	defer g.close()
	if err := <-g.done; err != nil {
		t.Fatal(err)
	}
}

// probeGrowth checks the mechanism of growOnRead, with the flags of the
// file descriptor of each event, without package store and like it:
// open, fstat, then io.ReadFull with room for the limit plus two bytes,
// whose first read(2) is the one held and gets the limit plus one byte
// (the next gives the end of the file). The error wraps errNoFanotify
// where the system has no fanotify permission events; any other one,
// such as one of the append or a file that did not grow, is an error of
// the test (review 28C2).
func probeGrowth(t *testing.T, path string, flags int) error {
	g, err := newGrower(t, path, flags, growWatchdog, true)
	if err != nil {
		return err
	}
	defer g.close()
	fh, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	fi, err := fh.Stat()
	if err != nil {
		fh.Close()
		return err
	}
	n, rerr := io.ReadFull(fh, make([]byte, store.MaxMailFile+2))
	fh.Close()
	if err := <-g.done; err != nil {
		return err
	}
	if rerr != io.ErrUnexpectedEOF {
		return fmt.Errorf("read: %v", rerr)
	}
	if fi.Size() != store.MaxMailFile || n != store.MaxMailFile+1 {
		return fmt.Errorf("the file did not grow within the first read: fstat %d bytes, read %d", fi.Size(), n)
	}
	return nil
}

// TestFanotifyError: only EPERM, EINVAL and ENOSYS of fanotify(7) skip
// the tests with growOnRead (review 28C2).
func TestFanotifyError(t *testing.T) {
	for _, tc := range []struct {
		errno syscall.Errno
		skip  bool
	}{
		{syscall.EPERM, true},
		{syscall.EINVAL, true},
		{syscall.ENOSYS, true},
		{syscall.EBADF, false},
		{syscall.EFAULT, false},
		{syscall.ENOENT, false},
		{syscall.EMFILE, false},
		{syscall.ENOMEM, false},
		{syscall.EACCES, false},
	} {
		err := fanotifyError("fanotify_mark", tc.errno)
		if errors.Is(err, errNoFanotify) != tc.skip || !errors.Is(err, tc.errno) {
			t.Errorf("%v: %v, want skip %v", tc.errno, err, tc.skip)
		}
	}
}

// TestGrowOnReadAppendFails: where the probe passes, an append that
// fails is an error of the probe, not a reason to skip: here the file
// descriptor of each event is opened read-only, so the append gives EBADF
// (review 28C2).
func TestGrowOnReadAppendFails(t *testing.T) {
	dir := t.TempDir()
	if err := probeGrowth(t, filepath.Join(dir, "probe"), appendFlags); errors.Is(err, errNoFanotify) {
		t.Skip(err)
	} else if err != nil {
		t.Fatal(err)
	}
	err := probeGrowth(t, filepath.Join(dir, "read-only"), syscall.O_RDONLY|syscall.O_LARGEFILE|syscall.O_CLOEXEC)
	if !errors.Is(err, syscall.EBADF) || errors.Is(err, errNoFanotify) {
		t.Fatalf("probe: %v, want the error of the append (EBADF)", err)
	}
}

// TestGrowOnReadCleanup: the group of growOnRead ends with the test that
// made it, also when the test does not close it (review 28C2, N2).
func TestGrowOnReadCleanup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	var g *grower
	t.Run("open", func(t *testing.T) {
		var err error
		if g, err = growOnRead(t, path); errors.Is(err, errNoFanotify) {
			t.Skip(err)
		} else if err != nil {
			t.Fatal(err)
		}
	})
	if g == nil {
		t.Skip("no fanotify permission events here (subtest open)")
	}
	select {
	case err := <-g.done:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("outcome %v, want the end of the group", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the group is still open 30 s after the end of its test")
	}
}

// readerEnv names, for the child of TestGrowOnReadOtherProcess, the file
// it reads.
const readerEnv = "GOMAIL_TEST_GROW_READER"

// TestGrowOnReadOtherProcess: a read of another process (the pid of the
// event; here a child of the test, elsewhere a scanner, for example) is
// allowed unchanged; the first read of this process gets the byte
// (review 28C2).
func TestGrowOnReadOtherProcess(t *testing.T) {
	if p := os.Getenv(readerEnv); p != "" {
		fh, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		defer fh.Close()
		if _, err := fh.Read(make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		return
	}
	path := filepath.Join(t.TempDir(), "file")
	g, err := growOnRead(t, path)
	if errors.Is(err, errNoFanotify) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestGrowOnReadOtherProcess$", "-test.count=1")
	cmd.Env = append(os.Environ(), readerEnv+"="+path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the child: %v\n%s", err, out)
	}
	size := func() int64 {
		t.Helper()
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Size()
	}
	if n := size(); n != store.MaxMailFile {
		t.Fatalf("after a read of another process: %d bytes, want %d", n, store.MaxMailFile)
	}
	fh, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = fh.Read(make([]byte, 1))
	fh.Close()
	if err != nil {
		t.Fatal(err)
	}
	g.wait(t)
	if n := size(); n != store.MaxMailFile+1 {
		t.Fatalf("after the first read of this process: %d bytes, want %d", n, store.MaxMailFile+1)
	}
}

// TestGrowOnReadWatchdog: a read held by an event nobody answers goes on
// once the watchdog closes the group, and the outcome is errGrowWatchdog
// (review 28C2, N1).
func TestGrowOnReadWatchdog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	g, err := newGrower(t, path, appendFlags, 200*time.Millisecond, false)
	if errors.Is(err, errNoFanotify) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	read := make(chan error, 1)
	go func() {
		fh, err := os.Open(path)
		if err == nil {
			_, err = fh.Read(make([]byte, 1))
			fh.Close()
		}
		read <- err
	}()
	select {
	case err := <-read:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the read is still held 30 s after the start")
	}
	select {
	case err := <-g.done:
		if !errors.Is(err, errGrowWatchdog) {
			t.Fatalf("outcome %v, want the watchdog", err)
		}
	default:
		t.Fatal("no outcome")
	}
}

// TestUnprocessedMailGrewBeyond: a mail file that grows beyond
// store.MaxMailFile while it is read, after fstat gave a size within the
// limit (the branch "grew beyond" of store.ReadFileLimited), is a verdict
// like one whose size fstat gives above the limit: Search takes the terms
// of the metadata, Index indexes the entry with them and deletes the
// marker, each with one warning "Format ungültig" (task 28, Nr. 107). The
// branch is reached without a change of package store: the mail file is
// replaced since the listing by a sparse file of store.MaxMailFile bytes
// that grows by one byte within the first read of it (growOnRead, a
// fanotify permission event that holds the read). The append does not
// race the reader (review 28C, F1: an append after the read, on inotify
// IN_ACCESS, came too late once store read the whole file with one
// read(2)), so every stage reaches the branch. Without fanotify
// permission events (they need CAP_SYS_ADMIN) the test is skipped with
// the reason, and only then (fanotifyError); any other failure of the
// probe (probeGrowth) fails it. A read held by an event nobody answers
// goes on with the watchdog of growOnRead, and the test fails; a group
// still open when the test ends is closed then (review 28C2, N1, N2).
func TestUnprocessedMailGrewBeyond(t *testing.T) {
	dir := t.TempDir()
	if err := probeGrowth(t, filepath.Join(dir, "probe"), appendFlags); errors.Is(err, errNoFanotify) {
		t.Skipf("the file cannot be made to grow within a read here: %v", err)
	} else if err != nil {
		t.Fatal(err)
	}
	// The branch of store.ReadFileLimited this test is about.
	path := filepath.Join(dir, "file")
	g, err := growOnRead(t, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReadFileLimited(path, store.MaxMailFile); !errors.Is(err, store.ErrTooLarge) || !strings.Contains(err.Error(), "grew beyond") {
		t.Fatalf("ReadFileLimited: %v, want the branch \"grew beyond\"", err)
	}
	g.wait(t)
	f := newFixture(t)
	f.send(t, envFrom, msgLongTo)
	m := mailBySubject(t, f, "longto")
	path = f.env.Store.MailFile(f.mbx, f.inbox(t), m.ID)
	f.u.Client.Close()
	armed := false
	g = nil
	client.SetLogHook(t, func(l translog.Log) translog.Log {
		return &vanishLog{Log: l, path: path, armed: &armed, then: func(path string) {
			var err error
			if g, err = growOnRead(t, path); err != nil {
				t.Error(err)
			}
		}}
	})
	c, err := client.Open(f.env.ClientConfig(f.u.Dir), testenv.Passphrase)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	restore := func() {
		t.Helper()
		if armed || g == nil {
			t.Fatal("the mail file was not replaced since the listing")
		}
		g.wait(t)
		g = nil
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".away", path); err != nil {
			t.Fatal(err)
		}
	}
	want := "WARNUNG: Suchbegriffe der Mail " + m.ID.String() + " nur aus ihren Metadaten: Format ungültig."
	warnings := func(stage string, n int) {
		t.Helper()
		if w := f.env.Warnings.Take(); len(w) != n || n == 1 && w[0] != want {
			t.Fatalf("%s: warnings %q", stage, w)
		}
	}
	armed = true
	if got := search(t, c, f.mbx, "to:addr139@recipients.example", ""); got != "" {
		t.Fatalf("search: %q", got)
	}
	restore()
	warnings("search", 1)
	armed = true
	if n, err := c.Index(f.mbx); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	restore()
	warnings("index", 1)
	if pendingCount(t, f.env, f.mbx, 1) != 0 {
		t.Fatal("marker left")
	}
	for _, tc := range []struct{ q, want string }{
		{"to:addr000@recipients.example", "longto"},
		{"to:addr139@recipients.example", ""},
	} {
		if got := search(t, c, f.mbx, tc.q, ""); got != tc.want {
			t.Fatalf("%s after index: %q, want %q", tc.q, got, tc.want)
		}
	}
	warnings("end", 0)
}
