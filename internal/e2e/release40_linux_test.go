//go:build linux

package e2e

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// otherUser is the effective user ID under which
// TestReleaseSwitchesLinkStatEACCES runs releaseEnvReads (nobody on most
// systems; it needs no entry in /etc/passwd).
const otherUser = 65534

// Options of prctl (linux/prctl.h), which package syscall does not name.
const (
	prGetDumpable = 3
	prSetDumpable = 4
)

// errUserSwitch marks an error of asUser that means this system does not
// let the test change the user of one thread (no CAP_SETUID, a user
// namespace without the user, no /proc): a reason to skip, not a fault.
var errUserSwitch = errors.New("cannot run one thread under another user")

// asUser runs f under the effective user ID uid on a goroutine of its
// own, locked to an OS thread of its own, and waits for f and for that
// thread to end (task 40 package 40B), within limits (asUserSwitch: a
// minute from the call until f returned, ten seconds more for the
// thread). It returns an error wrapping errUserSwitch when the thread
// could not be switched (f did not run) and nothing else went wrong,
// another error when f did not return (a panic, runtime.Goexit, or not
// within the limit), no thread was locked within the limit, or the
// thread did not end; such an error never wraps errUserSwitch, even
// after a switch that failed (task 42 package 42B): it is a fault of the
// runtime or the system, not a reason to skip. After a limit passed, f
// and its thread may still run under uid. Only the effective user ID
// changes (so does the file system user ID, which follows it); the real
// and saved user IDs, the group IDs and the supplementary groups stay
// those of the process.
// Goroutines that f starts run on other threads, under the user of the
// process, not under uid. f must not use t.FailNow and the like (it is
// not the goroutine of the test).
//
// Why no other test, server or program is affected (each point checked
// against go1.26.10 and Linux, and again against go1.27.5 in task 53):
//
//   - On Linux the credentials belong to each thread (task); a raw
//     setresuid changes those of the calling thread only. That is why
//     the call goes through syscall.RawSyscall: syscall.Setresuid and
//     syscall.Seteuid change every thread of the process (through
//     syscall.AllThreadsSyscall, or with cgo through the C library, which
//     signals every thread to do the same).
//   - runtime.LockOSThread comes first and is never undone: while the
//     goroutine is locked, no other goroutine runs on its thread, and
//     when it ends still locked, the runtime terminates the thread
//     instead of putting it back into its pool ("If the calling goroutine
//     exits without unlocking the thread, the thread will be terminated",
//     documentation of LockOSThread; gdestroy and mexit in
//     runtime/proc.go). That holds for a panic of f and for
//     runtime.Goexit as well, but not for the main thread of the process
//     (m0): the runtime keeps it, parked for good, as Linux would make
//     the process a zombie without it, and it is the thread whose
//     credentials stand for the process. So f never runs there: a
//     goroutine that finds itself locked to the main thread keeps it,
//     unchanged, while it starts another one (which cannot run on it
//     then), and unlocks it after (without that detour, about one run in
//     five left the main thread under uid). asUser waits until
//     /proc/self/task/<tid> is gone, so the thread is never used again
//     once asUser returns without an error (after a limit passed, the
//     thread still holds the goroutine of f, and no other; the main
//     thread, after that detour, stays locked to the goroutine that
//     waits on it, idle and under the user of the process, until f
//     returns).
//   - The runtime never clones a new thread (which would copy the
//     credentials) from a locked thread: newm hands that to its template
//     thread, which LockOSThread starts, if there is none yet, before it
//     locks, while this thread still has the credentials of the process.
//   - Other goroutines, the programs and servers other tests start
//     (os/exec forks from the thread of the goroutine that starts them)
//     and the files they write keep the user of the process.
//   - The only change for the whole process: when the effective user ID
//     of a thread changes, Linux sets the dumpable flag of the address
//     space all threads share to fs.suid_dumpable, 0 by default (no core
//     dump; the files under /proc/self belong to root). asUser restores
//     the flag it found (PR_SET_DUMPABLE) once the thread is gone. While
//     it lives, no process of the user uid may signal or trace it: its
//     real and saved user IDs are still those of the process.
//   - On 386 and arm, syscall.SYS_SETRESUID is the call with 16-bit IDs
//     (syscall.Seteuid uses it there as well); -1 and 65534 fit.
//
// TestReleaseSwitchesLinkStatEACCES checks this with and without -race,
// and TestReleaseSwitchesAsUser the errors and the limits.
func asUser(uid int, f func()) error {
	return asUserSwitch.run(uid, f)
}

// userSwitch holds the limits of asUser and two hooks into its goroutine
// for TestReleaseSwitchesAsUser.
type userSwitch struct {
	// wait bounds the time from the call until f has returned: within
	// it, the goroutine must have locked its thread, and f returned.
	wait time.Duration
	// linger bounds the time the thread takes to end after f.
	linger time.Duration
	// locked, when not nil, runs on the locked thread before asUser
	// learns its ID (never on the main thread).
	locked func()
	// setresuid, when not nil, runs on the locked thread in place of
	// the raw setresuid(-1, uid, -1).
	setresuid func(uid int) syscall.Errno
}

// asUserSwitch is how asUser runs: f gets a minute (it reads a small
// tree), the thread ten seconds to end.
var asUserSwitch = userSwitch{wait: time.Minute, linger: 10 * time.Second}

// run is asUser with the limits and hooks of s.
func (s userSwitch) run(uid int, f func()) error {
	// The first thread of the process: its entry lasts as long as the
	// process.
	if _, err := os.Lstat(fmt.Sprintf("/proc/self/task/%d", os.Getpid())); err != nil {
		return fmt.Errorf("%w: the threads of the process cannot be watched: %v", errUserSwitch, err)
	}
	before, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prGetDumpable, 0, 0)
	if e != 0 {
		return fmt.Errorf("%w: prctl(PR_GET_DUMPABLE): %v", errUserSwitch, e)
	}
	expire := time.NewTimer(s.wait)
	defer expire.Stop()
	// tid has no buffer: either asUser receives the ID of the locked
	// thread and the goroutine goes on to switch it, or asUser gave up
	// (quit closed) and the goroutine ends without a switch. In the
	// first case the switch may still come after asUser returned: when
	// the limit passes between the receive and setresuid, asUser returns
	// the fault that f did not return, and the goroutine then switches
	// and runs f all the same (task 42, H1 of the first review of 42B).
	tid := make(chan int)
	quit := make(chan struct{})
	done := make(chan error, 1)
	var run func()
	run = func() {
		runtime.LockOSThread()
		if syscall.Gettid() == os.Getpid() {
			// The main thread, which the runtime keeps (wedged) rather
			// than end it. Untouched, it stays locked to this goroutine,
			// so the goroutine started here cannot run on it, until that
			// one has run f, and then goes back to the pool.
			held := make(chan struct{})
			go func() {
				defer close(held)
				run()
			}()
			<-held
			runtime.UnlockOSThread()
			return
		}
		// Never unlocked: the thread ends with this goroutine.
		if s.locked != nil {
			s.locked()
		}
		select {
		case tid <- syscall.Gettid():
		case <-quit:
			return
		}
		var e syscall.Errno
		if s.setresuid != nil {
			e = s.setresuid(uid)
		} else {
			_, _, e = syscall.RawSyscall(syscall.SYS_SETRESUID, ^uintptr(0), uintptr(uid), ^uintptr(0))
		}
		if e != 0 {
			done <- fmt.Errorf("%w: setresuid(-1, %d, -1): %v", errUserSwitch, uid, e)
			return
		}
		if got := os.Geteuid(); got != uid {
			done <- fmt.Errorf("effective user ID %d after setresuid(-1, %d, -1)", got, uid)
			return
		}
		returned := false
		defer func() {
			if !returned {
				done <- fmt.Errorf("the function run as user %d did not return (panic: %v, or runtime.Goexit)", uid, recover())
			}
		}()
		f()
		returned = true
		done <- nil
	}
	go run()
	var task string
	select {
	case id := <-tid:
		task = fmt.Sprintf("/proc/self/task/%d", id)
	case <-expire.C:
		close(quit)
		return fmt.Errorf("no thread locked to run a function as user %d within %v; none will be switched", uid, s.wait)
	}
	var err error
	select {
	case err = <-done:
	case <-expire.C:
		// f may still run, as uid: its thread is not waited for, and
		// the dumpable flag stays as Linux set it.
		return fmt.Errorf("the function run as user %d did not return within %v; its thread %s may still run as that user", uid, s.wait, task)
	}
	// From here on an error is a fault: the thread may live on. err
	// (also errUserSwitch, setresuid failed) is kept as text only.
	fault := func(e error) error {
		if err != nil {
			return fmt.Errorf("%v; %w", err, e)
		}
		return e
	}
	for deadline := time.Now().Add(s.linger); ; time.Sleep(time.Millisecond) {
		_, serr := os.Lstat(task)
		if errors.Is(serr, fs.ErrNotExist) {
			break
		}
		if serr == nil && time.Now().After(deadline) {
			serr = fmt.Errorf("still there after %v", s.linger)
		}
		if serr != nil {
			// The flag stays as Linux set it: the thread may live.
			return fault(fmt.Errorf("the thread of user %d does not end: %s: %v", uid, task, serr))
		}
	}
	if now, _, _ := syscall.RawSyscall(syscall.SYS_PRCTL, prGetDumpable, 0, 0); now != before {
		if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, before, 0); e != 0 {
			return fault(fmt.Errorf("prctl(PR_SET_DUMPABLE, %d), the flag before the thread of user %d: %v", before, uid, e))
		}
	}
	return err
}

// threadUIDs returns the user IDs of each thread of the process, by its
// thread ID, from the line Uid of /proc/self/task/<tid>/status: real,
// effective, saved and file system user ID. A thread that ends during
// the scan is left out.
func threadUIDs() (map[int][4]int, error) {
	const dir = "/proc/self/task"
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	ids := map[int][4]int{}
	for _, e := range ents {
		tid, err := strconv.Atoi(e.Name())
		if err != nil {
			return nil, fmt.Errorf("%s/%s: not a thread ID", dir, e.Name())
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name(), "status"))
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var line []string
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) > 0 && f[0] == "Uid:" {
				line = f[1:]
			}
		}
		if len(line) != 4 {
			return nil, fmt.Errorf("%s/%d/status: line Uid: %q, want four IDs", dir, tid, line)
		}
		var u [4]int
		for i, f := range line {
			if u[i], err = strconv.Atoi(f); err != nil {
				return nil, fmt.Errorf("%s/%d/status: line Uid: %v", dir, tid, err)
			}
		}
		ids[tid] = u
	}
	return ids, nil
}

// TestReleaseSwitchesLinkStatEACCES (task 40 package 40B): the case
// EACCES of TestReleaseSwitchesLinkStat for a test run as root, which
// follows any link: os.Stat and releaseEnvReads run under the user
// otherUser, on a thread of their own (asUser), and releaseEnvReads must
// fail with EACCES on a link _x into a directory without search
// permission: the error of os.Stat at _x (*fs.PathError, task 42 package
// 42B). Meanwhile another goroutine, on another thread, still runs as
// root and follows _x; the process is dumpable before (task 42,
// Nacharbeit 42B2) and after. Since task 42 (package 42B, H1 of the
// first review of 40B) the user IDs of every thread are read from
// /proc/self/task/*/status before asUser, by that goroutine while f
// runs, and after asUser: before and after, every thread has the IDs of
// the process; while f runs, its thread alone has the effective and file
// system user ID otherUser, its real and saved user ID unchanged, and
// every other thread the IDs of the process. Run as another user, the
// case EACCES of TestReleaseSwitchesLinkStat makes the same tree and
// wants the same error (releaseStatErr, since Nacharbeit 42B2), in the
// goroutine of the test; this test is skipped then.
func TestReleaseSwitchesLinkStatEACCES(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("not run as root: the case EACCES of TestReleaseSwitchesLinkStat runs under this user")
	}
	dir, root := releaseLockedLink(t)
	// t.TempDir makes the directory above dir with mode 0700
	// (os.MkdirTemp), and dir with mode 0777 less the umask (0700 under
	// umask 077); otherUser must search both to reach root.
	for _, d := range []string{dir, filepath.Dir(dir)} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "_x")
	dumpable, _, _ := syscall.RawSyscall(syscall.SYS_PRCTL, prGetDumpable, 0, 0)
	// process holds the user IDs that every thread has before asUser.
	var process [4]int
	if ids, err := threadUIDs(); err != nil {
		t.Skipf("the threads of the process cannot be read: %v", err)
	} else {
		n := 0
		for tid, u := range ids {
			if n == 0 {
				process = u
			} else if u != process {
				t.Fatalf("thread %d with the user IDs %v before asUser, another %v", tid, u, process)
			}
			n++
		}
		if n == 0 {
			t.Fatal("no thread in /proc/self/task")
		}
	}
	// An exec leaves a test binary run as root dumpable (1). An earlier
	// asUser that gave up after its switch leaves the flag as Linux set
	// it (fs.suid_dumpable, 0 by default) for the rest of the process;
	// the check after asUser would then compare that value with itself
	// and show nothing (task 42, L1 of the first review of 42B).
	if dumpable != 1 {
		t.Fatalf("dumpable flag of the process %d before asUser, want 1: an earlier asUser that gave up may have left it, and the flag after asUser would show nothing", dumpable)
	}
	// other is what another goroutine found while f ran.
	type other struct {
		err  error
		ids  map[int][4]int
		scan error
	}
	var (
		euid, tid             int
		rootErr, statErr, err error
		reads                 []envRead
		problems              []string
		meanwhile             other
	)
	if aerr := asUser(otherUser, func() {
		euid, tid = os.Geteuid(), syscall.Gettid()
		_, rootErr = os.ReadDir(root)
		_, statErr = os.Stat(link)
		reads, problems, err = releaseEnvReads(root)
		c := make(chan other)
		go func() {
			var o other
			o.ids, o.scan = threadUIDs()
			if id := os.Geteuid(); id != 0 {
				o.err = fmt.Errorf("effective user ID %d", id)
			} else {
				_, o.err = os.Stat(link)
			}
			c <- o
		}()
		meanwhile = <-c
	}); errors.Is(aerr, errUserSwitch) {
		t.Skipf("%v; EACCES cannot be made", aerr)
	} else if aerr != nil {
		t.Fatal(aerr)
	}
	if euid != otherUser {
		t.Errorf("effective user ID %d in the function of asUser, want %d", euid, otherUser)
	}
	if meanwhile.err != nil {
		t.Errorf("another goroutine while a thread runs as user %d: %v; want it to follow %s as root", otherUser, meanwhile.err, link)
	}
	if id := os.Geteuid(); id != 0 {
		t.Errorf("effective user ID %d after asUser, want 0", id)
	}
	if now, _, _ := syscall.RawSyscall(syscall.SYS_PRCTL, prGetDumpable, 0, 0); now != dumpable {
		t.Errorf("dumpable flag of the process %d after asUser, %d before", now, dumpable)
	}
	if meanwhile.scan != nil {
		t.Errorf("the threads while f runs: %v", meanwhile.scan)
	} else {
		switched := [4]int{process[0], otherUser, process[2], otherUser}
		if u, ok := meanwhile.ids[tid]; !ok || u != switched {
			t.Errorf("thread %d of f while it runs: user IDs %v (found %v), want %v", tid, u, ok, switched)
		}
		for id, u := range meanwhile.ids {
			if id != tid && u != process {
				t.Errorf("thread %d while thread %d of f runs as user %d: user IDs %v, want those of the process %v", id, tid, otherUser, u, process)
			}
		}
	}
	if ids, err := threadUIDs(); err != nil {
		t.Errorf("the threads after asUser: %v", err)
	} else {
		if _, ok := ids[tid]; ok {
			t.Errorf("thread %d of f still there after asUser", tid)
		}
		for id, u := range ids {
			if u != process {
				t.Errorf("thread %d after asUser: user IDs %v, want those of the process %v", id, u, process)
			}
		}
	}
	if rootErr != nil {
		t.Skipf("as user %d: %v; a directory above the temporary directory cannot be searched, EACCES cannot be made", otherUser, rootErr)
	}
	if !errors.Is(statErr, syscall.EACCES) {
		t.Skipf("as user %d, os.Stat of the link: %v; this system does not deny the search, EACCES cannot be made", otherUser, statErr)
	}
	if !releaseStatErr(err, link, syscall.EACCES) {
		t.Errorf("releaseEnvReads as user %d, a link _x into a directory without search permission: %q, %q, %v; want the error EACCES of os.Stat at %s", otherUser, reads, problems, err, link)
	}
}

// TestReleaseRelativeTMPDIRLinux (task 43 package 43B, hint (3) of the
// review of 30B): TestReleaseSwitchesLinkStatEACCES with a relative
// TMPDIR, as TestReleaseRelativeTMPDIR runs the other tests of the walk.
func TestReleaseRelativeTMPDIRLinux(t *testing.T) {
	runRelativeTMPDIR(t, map[string]func(*testing.T){"LinkStatEACCES": TestReleaseSwitchesLinkStatEACCES})
}

// TestReleaseSwitchesAsUser (task 42 package 42B, L1 and L2 of the first
// review of 40B): asUser reports a fault, never errUserSwitch (a reason
// to skip), when its thread does not end after a switch that failed,
// and it does not wait without end: for a thread to lock, nor for f.
// Each case runs userSwitch.run with the effective user ID of the test
// (a switch that changes nothing, which any user may make; the dumpable
// flag stays) and with hooks:
//
//   - setresuid fails (EPERM): errUserSwitch, f does not run (the skip
//     of TestReleaseSwitchesLinkStatEACCES stays);
//   - setresuid fails and unlocks the thread, which then goes back to the
//     pool and lingers (as after mutant M4 of 40B): a fault naming both;
//   - f blocks beyond wait: a fault within the limit; f starts (also
//     after asUser returned) and, once it returns, its thread ends (a
//     try that ends in the fault of the next case, no thread locked
//     within the limit, is logged and made again, up to three tries);
//   - the goroutine has locked a thread but blocks beyond wait before
//     asUser learns it: a fault within the limit, and once it goes on,
//     the thread ends without a switch and without f.
//
// asUser must return within 30 seconds in each case; the test fails
// otherwise instead of waiting for the limit of go test.
func TestReleaseSwitchesAsUser(t *testing.T) {
	if _, err := os.Lstat(fmt.Sprintf("/proc/self/task/%d", os.Getpid())); err != nil {
		t.Skipf("the threads of the process cannot be watched: %v", err)
	}
	uid := os.Geteuid()
	call := func(t *testing.T, s userSwitch, f func()) error {
		t.Helper()
		c := make(chan error, 1)
		go func() { c <- s.run(uid, f) }()
		select {
		case err := <-c:
			return err
		case <-time.After(30 * time.Second):
			t.Fatalf("asUser did not return within 30s (wait %v, linger %v)", s.wait, s.linger)
			return nil
		}
	}
	// gone waits until the thread tid has ended.
	gone := func(t *testing.T, tid int) {
		t.Helper()
		task := fmt.Sprintf("/proc/self/task/%d", tid)
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
			if _, err := os.Lstat(task); errors.Is(err, fs.ErrNotExist) {
				return
			} else if err != nil || time.Now().After(deadline) {
				t.Fatalf("thread %s does not end: %v", task, err)
			}
		}
	}
	fault := func(t *testing.T, err error, want ...string) {
		t.Helper()
		if err == nil || errors.Is(err, errUserSwitch) {
			t.Fatalf("asUser: %v; want a fault, not errUserSwitch", err)
		}
		for _, w := range want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("asUser: %v; want %q in it", err, w)
			}
		}
	}

	t.Run("switch fails", func(t *testing.T) {
		var ran atomic.Bool
		err := call(t, userSwitch{
			wait:      time.Minute,
			linger:    10 * time.Second,
			setresuid: func(int) syscall.Errno { return syscall.EPERM },
		}, func() { ran.Store(true) })
		if !errors.Is(err, errUserSwitch) || !strings.Contains(err.Error(), syscall.EPERM.Error()) {
			t.Errorf("asUser: %v; want errUserSwitch with %v", err, syscall.EPERM)
		}
		if ran.Load() {
			t.Error("f ran after the switch failed")
		}
	})

	t.Run("switch fails, thread lingers", func(t *testing.T) {
		var ran atomic.Bool
		err := call(t, userSwitch{
			wait:   time.Minute,
			linger: 200 * time.Millisecond,
			setresuid: func(int) syscall.Errno {
				runtime.UnlockOSThread()
				return syscall.EPERM
			},
		}, func() { ran.Store(true) })
		fault(t, err, syscall.EPERM.Error(), "does not end", "still there after 200ms")
		if ran.Load() {
			t.Error("f ran after the switch failed")
		}
	})

	t.Run("f blocks", func(t *testing.T) {
		// A goroutine that does not lock its thread within the second
		// (a stall of over a second between the call and the ID; task
		// 43 package 43B, the low finding of the re-review of 42B2)
		// makes asUser give up with the fault of the case "no thread
		// locked": f never starts. That case is checked below; here it
		// is logged and tried again, at most three times in all.
		for try := 1; ; try++ {
			release := make(chan struct{})
			started := make(chan int, 1)
			err := call(t, userSwitch{wait: time.Second, linger: 10 * time.Second}, func() {
				started <- syscall.Gettid()
				<-release
			})
			close(release)
			if try < 3 && err != nil && strings.Contains(err.Error(), "no thread locked") {
				// asUser gave up before it learned the thread: f cannot
				// have started.
				select {
				case <-started:
					t.Fatalf("try %d: %v; but f started", try, err)
				default:
				}
				t.Logf("try %d: %v; trying again", try, err)
				continue
			}
			fault(t, err, "did not return within 1s")
			// asUser learned the thread, so the goroutine goes on to f,
			// but under load the limit may pass before f starts (task 42,
			// L2 of the first review of 42B): wait for it, within a bound.
			select {
			case tid := <-started:
				gone(t, tid)
			case <-time.After(30 * time.Second):
				t.Error("f did not start within 30s after asUser returned")
			}
			return
		}
	})

	t.Run("no thread locked", func(t *testing.T) {
		hold := make(chan struct{})
		locked := make(chan int, 1)
		var switched, ran atomic.Bool
		err := call(t, userSwitch{
			wait:   200 * time.Millisecond,
			linger: 10 * time.Second,
			locked: func() {
				locked <- syscall.Gettid()
				<-hold
			},
			setresuid: func(int) syscall.Errno {
				switched.Store(true)
				return 0
			},
		}, func() { ran.Store(true) })
		close(hold)
		fault(t, err, "no thread locked", "within 200ms")
		// The goroutine goes on now and must end, and its thread with it.
		gone(t, <-locked)
		if switched.Load() || ran.Load() {
			t.Errorf("after asUser gave up: setresuid called %v, f run %v; want neither", switched.Load(), ran.Load())
		}
	})
}
