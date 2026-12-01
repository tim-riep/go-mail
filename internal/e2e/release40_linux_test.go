//go:build linux

package e2e

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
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
// thread to end (task 40 package 40B). It returns an error wrapping
// errUserSwitch when the thread could not be switched (f did not run),
// another error when f did not return (a panic or runtime.Goexit) or the
// thread did not end. Only the effective user ID changes (so does the
// file system user ID, which follows it); the real and saved user IDs,
// the group IDs and the supplementary groups stay those of the process.
// Goroutines that f starts run on other threads, under the user of the
// process, not under uid. f must not use t.FailNow and the like (it is
// not the goroutine of the test).
//
// Why no other test, server or program is affected (each point checked
// against go1.26.10 and Linux):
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
//     once asUser returns.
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
// TestReleaseSwitchesLinkStatEACCES checks this with and without -race.
func asUser(uid int, f func()) error {
	// The first thread of the process: its entry lasts as long as the
	// process.
	if _, err := os.Lstat(fmt.Sprintf("/proc/self/task/%d", os.Getpid())); err != nil {
		return fmt.Errorf("%w: the threads of the process cannot be watched: %v", errUserSwitch, err)
	}
	before, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prGetDumpable, 0, 0)
	if e != 0 {
		return fmt.Errorf("%w: prctl(PR_GET_DUMPABLE): %v", errUserSwitch, e)
	}
	tid := make(chan int, 1)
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
		tid <- syscall.Gettid()
		if _, _, e := syscall.RawSyscall(syscall.SYS_SETRESUID, ^uintptr(0), uintptr(uid), ^uintptr(0)); e != 0 {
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
	task := fmt.Sprintf("/proc/self/task/%d", <-tid)
	err := <-done
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		_, serr := os.Lstat(task)
		if errors.Is(serr, fs.ErrNotExist) {
			break
		}
		if serr == nil && time.Now().After(deadline) {
			serr = errors.New("still there after 10s")
		}
		if serr != nil {
			// The flag stays as Linux set it: the thread may live.
			return errors.Join(err, fmt.Errorf("the thread of user %d does not end: %s: %v", uid, task, serr))
		}
	}
	if now, _, _ := syscall.RawSyscall(syscall.SYS_PRCTL, prGetDumpable, 0, 0); now != before {
		if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, before, 0); e != 0 {
			return errors.Join(err, fmt.Errorf("prctl(PR_SET_DUMPABLE, %d), the flag before the thread of user %d: %v", before, uid, e))
		}
	}
	return err
}

// TestReleaseSwitchesLinkStatEACCES (task 40 package 40B): the case
// EACCES of TestReleaseSwitchesLinkStat for a test run as root, which
// follows any link: os.Stat and releaseEnvReads run under the user
// otherUser, on a thread of their own (asUser), and releaseEnvReads must
// fail with EACCES on a link _x into a directory without search
// permission. Meanwhile another goroutine, on another thread, still runs
// as root and follows _x; the process is as dumpable after as before.
// Run as another user, the case of TestReleaseSwitchesLinkStat does the
// same in the goroutine of the test; this test is skipped then.
func TestReleaseSwitchesLinkStatEACCES(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("not run as root: the case EACCES of TestReleaseSwitchesLinkStat runs under this user")
	}
	dir, root := releaseLockedLink(t)
	// t.TempDir makes dir and the directory above it with mode 0700;
	// otherUser must search both to reach root.
	for _, d := range []string{dir, filepath.Dir(dir)} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "_x")
	dumpable, _, _ := syscall.RawSyscall(syscall.SYS_PRCTL, prGetDumpable, 0, 0)
	var (
		euid                            int
		rootErr, statErr, err, otherErr error
		reads                           []envRead
		problems                        []string
	)
	if aerr := asUser(otherUser, func() {
		euid = os.Geteuid()
		_, rootErr = os.ReadDir(root)
		_, statErr = os.Stat(link)
		reads, problems, err = releaseEnvReads(root)
		other := make(chan error)
		go func() {
			if id := os.Geteuid(); id != 0 {
				other <- fmt.Errorf("effective user ID %d", id)
				return
			}
			_, err := os.Stat(link)
			other <- err
		}()
		otherErr = <-other
	}); errors.Is(aerr, errUserSwitch) {
		t.Skipf("%v; EACCES cannot be made", aerr)
	} else if aerr != nil {
		t.Fatal(aerr)
	}
	if euid != otherUser {
		t.Errorf("effective user ID %d in the function of asUser, want %d", euid, otherUser)
	}
	if otherErr != nil {
		t.Errorf("another goroutine while a thread runs as user %d: %v; want it to follow %s as root", otherUser, otherErr, link)
	}
	if id := os.Geteuid(); id != 0 {
		t.Errorf("effective user ID %d after asUser, want 0", id)
	}
	if now, _, _ := syscall.RawSyscall(syscall.SYS_PRCTL, prGetDumpable, 0, 0); now != dumpable {
		t.Errorf("dumpable flag of the process %d after asUser, %d before", now, dumpable)
	}
	if rootErr != nil {
		t.Skipf("as user %d: %v; a directory above the temporary directory cannot be searched, EACCES cannot be made", otherUser, rootErr)
	}
	if !errors.Is(statErr, syscall.EACCES) {
		t.Skipf("as user %d, os.Stat of the link: %v; this system does not deny the search, EACCES cannot be made", otherUser, statErr)
	}
	if !errors.Is(err, syscall.EACCES) {
		t.Errorf("releaseEnvReads as user %d, a link _x into a directory without search permission: %q, %q, %v; want the error EACCES", otherUser, reads, problems, err)
	}
}
