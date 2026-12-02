//go:build linux

package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// sameErrors fails unless got, an error marked by classified, keeps
// everything of the error inner it marks: the text, every target of
// targets for errors.Is, and the *fs.PathError for errors.As (task 44 A:
// only the cause of a warning may change, never what a caller decides).
func sameErrors(t *testing.T, name string, got, inner error, targets []error) {
	t.Helper()
	if got.Error() != inner.Error() {
		t.Errorf("%s: text %q, want %q", name, got.Error(), inner.Error())
	}
	for _, target := range targets {
		if errors.Is(got, target) != errors.Is(inner, target) {
			t.Errorf("%s: errors.Is(%v) %v, inner %v", name, target, errors.Is(got, target), errors.Is(inner, target))
		}
	}
	var pg, pi *fs.PathError
	if errors.As(got, &pg) != errors.As(inner, &pi) || pg != pi {
		t.Errorf("%s: errors.As(*fs.PathError) %v, inner %v", name, pg, pi)
	}
}

// systemTargets are the errors that callers or tests look for in an
// error of the system on a file.
var systemTargets = []error{
	fs.ErrNotExist, fs.ErrPermission, fs.ErrExist, syscall.ENXIO, syscall.ELOOP,
	syscall.ENOTDIR, syscall.EISDIR, syscall.EIO, syscall.EACCES,
	ErrNotFound, ErrNotRegular, ErrTooLarge, ErrLocked, ErrExists,
}

// TestReadFileLimitedUnreadable (backlog 113, task 44 A): an error of
// the system on the open (ENXIO of a socket, ELOOP, ENOTDIR, and EACCES
// where the process gets it) or on the read (EIO of /proc/self/mem) of
// a file read by ReadFileLimited is ErrUnreadable, with the text and
// every other target of errors.Is and errors.As of the error of the
// system (sameErrors), and never ErrLockFile. A missing file, one that
// is no regular file and one too large keep their sentinel and are not
// ErrUnreadable.
func TestReadFileLimitedUnreadable(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "sock")
	if err := syscall.Mknod(sock, syscall.S_IFSOCK|0o600, 0); err != nil {
		t.Fatal(err)
	}
	loop := filepath.Join(dir, "loop")
	if err := os.Symlink("loop", loop); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, path string
		errno      syscall.Errno
		op         string
	}{
		{"socket", sock, syscall.ENXIO, "open"},
		{"loop", loop, syscall.ELOOP, "open"},
		{"notdir", filepath.Join(file, "x"), syscall.ENOTDIR, "open"},
		// A regular file of size 0 by fstat whose read at offset 0
		// fails with EIO: the error of the read, not of the open.
		{"read", "/proc/self/mem", syscall.EIO, "read"},
	}
	denied := filepath.Join(dir, "denied")
	if err := os.WriteFile(denied, []byte("x"), 0); err != nil {
		t.Fatal(err)
	}
	if fh, err := os.Open(denied); errors.Is(err, syscall.EACCES) {
		cases = append(cases, struct {
			name, path string
			errno      syscall.Errno
			op         string
		}{"eacces", denied, syscall.EACCES, "open"})
	} else {
		if err == nil {
			fh.Close()
		}
		t.Logf("EACCES not checked: a file with mode 000 gives %v here (CAP_DAC_OVERRIDE or CAP_DAC_READ_SEARCH, as root)", err)
	}
	for _, c := range cases {
		_, err := ReadFileLimited(c.path, MaxRecordFile)
		var pe *fs.PathError
		if !errors.Is(err, ErrUnreadable) || !errors.Is(err, c.errno) || !errors.As(err, &pe) || pe.Op != c.op || pe.Path != c.path {
			t.Fatalf("%s: %v", c.name, err)
		}
		if errors.Is(err, ErrLockFile) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrNotRegular) || errors.Is(err, ErrTooLarge) {
			t.Fatalf("%s: %v names another cause", c.name, err)
		}
		inner := errors.Unwrap(err)
		if _, ok := inner.(*fs.PathError); !ok || errors.Is(inner, ErrUnreadable) {
			t.Fatalf("%s: inner error %T %v", c.name, inner, inner)
		}
		sameErrors(t, c.name, err, inner, systemTargets)
	}
	// The text is that of the error of the system, as before task 44.
	if _, err := ReadFileLimited(sock, MaxRecordFile); err.Error() != "open "+sock+": no such device or address" {
		t.Fatalf("text of the socket: %q", err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, path string
		max        int64
		want       error
	}{
		{"missing", filepath.Join(dir, "missing"), MaxRecordFile, ErrNotFound},
		{"fifo", fifo, MaxRecordFile, ErrNotRegular},
		{"dir", dir, MaxRecordFile, ErrNotRegular},
		{"large", file, 4, ErrTooLarge},
	} {
		_, err := ReadFileLimited(c.path, c.max)
		var pe *fs.PathError
		if !errors.Is(err, c.want) || errors.Is(err, ErrUnreadable) || errors.Is(err, ErrLockFile) || errors.As(err, &pe) {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	if data, err := ReadFileLimited(file, MaxRecordFile); err != nil || string(data) != "0123456789" {
		t.Fatalf("regular file: %q %v", data, err)
	}
}

// TestUnreadableOnlyPathError: unreadable marks an error that holds an
// *fs.PathError, also wrapped, and returns every other error, nil
// included, as it is (the same value).
func TestUnreadableOnlyPathError(t *testing.T) {
	pe := &fs.PathError{Op: "open", Path: "x", Err: syscall.EIO}
	for _, err := range []error{pe, errors.Join(errors.New("y"), pe)} {
		got := unreadable(err)
		if !errors.Is(got, ErrUnreadable) || errors.Unwrap(got) != err || got.Error() != err.Error() {
			t.Fatalf("%v: %v", err, got)
		}
	}
	for _, err := range []error{nil, ErrNotFound, ErrNotRegular, ErrTooLarge, syscall.EIO, errors.New("z")} {
		if got := unreadable(err); got != err {
			t.Fatalf("%v: %v", err, got)
		}
	}
}

// TestLockFileErr (backlog 113, task 44 A): an error of the lock file
// itself is ErrLockFile for lockFile, tryLockFile, LockPath and
// probeLock: a FIFO (also ErrNotRegular, with the text of before), a
// socket (ENXIO on the open), a directory (EISDIR on the open) and a
// path whose directory is missing (ENOENT on the create; probeLock:
// fs.ErrNotExist, on which CheckPeerLock reports ErrPeerLock), each
// with the text and every other target of errors.Is and errors.As of
// the error itself (sameErrors) and never ErrUnreadable. A lock held by
// this process is ErrLocked, not ErrLockFile; a regular lock file locks.
func TestLockFileErr(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "sock")
	if err := syscall.Mknod(sock, syscall.S_IFSOCK|0o600, 0); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "dir")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing", "lock")
	calls := []struct {
		name string
		lock func(string) error
	}{
		{"lockFile", func(p string) error { return released(lockFile(p)) }},
		{"tryLockFile", func(p string) error { return released(tryLockFile(p)) }},
		{"LockPath", func(p string) error { return released(LockPath(p)) }},
		{"probeLock", probeLock},
	}
	for _, c := range []struct {
		name, path string
		want       error
		text       string
	}{
		{"fifo", fifo, ErrNotRegular, "store: lock fifo is not a regular file"},
		{"socket", sock, syscall.ENXIO, "open " + sock + ": no such device or address"},
		{"dir", sub, syscall.EISDIR, "open " + sub + ": is a directory"},
		{"missing", missing, fs.ErrNotExist, "open " + missing + ": no such file or directory"},
	} {
		for _, call := range calls {
			name := c.name + " " + call.name
			err := call.lock(c.path)
			if !errors.Is(err, ErrLockFile) || !errors.Is(err, c.want) || errors.Is(err, ErrUnreadable) || errors.Is(err, ErrLocked) || err.Error() != c.text {
				t.Fatalf("%s: %v", name, err)
			}
			inner := errors.Unwrap(err)
			if inner == nil || errors.Is(inner, ErrLockFile) {
				t.Fatalf("%s: inner error %v", name, inner)
			}
			sameErrors(t, name, err, inner, systemTargets)
		}
	}
	p := filepath.Join(dir, "lock")
	unlock, err := tryLockFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := released(tryLockFile(p)); err != ErrLocked {
		t.Fatalf("held lock: %v", err)
	}
	if err := probeLock(p); err != ErrLocked {
		t.Fatalf("probe of the held lock: %v", err)
	}
	unlock()
	if err := probeLock(p); err != nil {
		t.Fatalf("probe of the released lock: %v", err)
	}
	s, err := Init(filepath.Join(dir, "data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CheckPeerLock(RoleServer); !errors.Is(err, ErrPeerLock) || errors.Is(err, ErrLockFile) {
		t.Fatalf("CheckPeerLock without a lock file: %v", err)
	}
}

// released releases a lock taken and returns the error of taking it.
func released(unlock func(), err error) error {
	if err == nil {
		unlock()
	}
	return err
}
