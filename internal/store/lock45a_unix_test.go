//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package store

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"syscall"
	"testing"
)

// TestLockFailedMarked (backlog 113, task 45 A, L2 of the review of
// 44 A): the error of lockPath for an error of fcntl on the open lock
// file has the text it had before ("store: lock <name>: <errno>"), and
// errors.Is finds in it what it found before (the errno, and through it
// fs.ErrPermission for EACCES) and ErrLockFailed as well, but not
// ErrLockFile, ErrLocked or ErrUnreadable. A file system without a lock
// service (ENOLCK) is not at hand in a test, so the test calls
// lockFailed; that lockPath gives the error of fcntl only through it is
// checked in the source (TestReadErrLockFailedCalled).
func TestLockFailedMarked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mailboxes", "x", "lock")
	for _, errno := range []syscall.Errno{syscall.ENOLCK, syscall.EDEADLK, syscall.EACCES, syscall.EINVAL} {
		old := fmt.Errorf("store: lock %s: %w", filepath.Base(path), errno)
		err := lockFailed(path, errno)
		if err.Error() != old.Error() || err.Error() != "store: lock lock: "+errno.Error() {
			t.Fatalf("%v: text %q, want %q", errno, err, old)
		}
		if !errors.Is(err, ErrLockFailed) || !errors.Is(err, errno) || errors.Is(err, ErrLockFile) ||
			errors.Is(err, ErrLocked) || errors.Is(err, ErrUnreadable) || errors.Is(err, ErrNotRegular) {
			t.Fatalf("%v: %v is not only ErrLockFailed and the errno", errno, err)
		}
		for _, target := range []error{fs.ErrPermission, fs.ErrNotExist, fs.ErrExist, ErrPeerLock} {
			if errors.Is(err, target) != errors.Is(old, target) {
				t.Fatalf("%v: errors.Is(%v) %t, before %t", errno, target, errors.Is(err, target), errors.Is(old, target))
			}
		}
		var got syscall.Errno
		if !errors.As(err, &got) || got != errno {
			t.Fatalf("%v: errors.As gives %v", errno, got)
		}
	}
	// The marks of lockFileErr and lockFailed do not mix.
	if file := lockFileErr(syscall.ENXIO); errors.Is(file, ErrLockFailed) || !errors.Is(file, ErrLockFile) {
		t.Fatalf("lockFileErr: %v", file)
	}
}
