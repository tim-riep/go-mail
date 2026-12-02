//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package store

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// File locks (9.1) are POSIX record locks (fcntl) over the whole file,
// never flock: only record locks are enforced across machines by NFSv4.
//
// On Linux they are open file description locks (F_OFD_SETLK,
// F_OFD_SETLKW, lock_linux.go). They belong to one open file description:
// two descriptors of the same process conflict, and only closing that
// description releases the lock.
//
// The other Unix systems only have process locks (F_SETLK, F_SETLKW) with
// two pitfalls: a process never conflicts with itself, and closing any
// descriptor of the file releases every lock the process holds on it,
// even one taken through another descriptor. Therefore each lock is held
// through exactly one descriptor: a registry in the process serializes
// the locks of one path, a lock file is opened only by the holder of its
// registry entry and closed only on release, and nothing else in the
// program opens lock files. The registry is used on Linux as well.

// lockRegistry holds the lock paths this process holds or is acquiring.
var lockRegistry = struct {
	sync.Mutex
	held map[string]chan struct{} // closed on release
}{held: map[string]chan struct{}{}}

// reserve takes the registry entry of path. Without wait it reports
// ErrLocked if the process holds path already.
func reserve(path string, wait bool) error {
	for {
		lockRegistry.Lock()
		ch, busy := lockRegistry.held[path]
		if !busy {
			lockRegistry.held[path] = make(chan struct{})
			lockRegistry.Unlock()
			return nil
		}
		lockRegistry.Unlock()
		if !wait {
			return ErrLocked
		}
		<-ch
	}
}

// reserved reports whether this process holds the registry entry of path.
func reserved(path string) bool {
	lockRegistry.Lock()
	defer lockRegistry.Unlock()
	_, ok := lockRegistry.held[path]
	return ok
}

func unreserve(path string) {
	lockRegistry.Lock()
	ch := lockRegistry.held[path]
	delete(lockRegistry.held, path)
	lockRegistry.Unlock()
	close(ch)
}

// openLockFile opens path for reading and writing, creating it with mode
// FilePerm if it does not exist. An existing path is opened with
// openExistingLock. Every error is marked as ErrLockFile, with its text
// unchanged (lockFileErr).
func openLockFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		if err := f.Chmod(FilePerm); err != nil {
			f.Close()
			return nil, lockFileErr(err)
		}
		return f, nil
	}
	if !errors.Is(err, fs.ErrExist) {
		return nil, lockFileErr(err)
	}
	return openExistingLock(path)
}

// lockFileErr marks err, an error of the lock file itself, as
// ErrLockFile (backlog 113, task 44 A): the cause of a warning then
// names the lock file, not the file that was to be read or written
// under the lock. The text of err and everything errors.Is and
// errors.As find in it stay (classified). Only errors of the lock file
// itself are marked (openLockFile, openExistingLock): an error of fcntl
// on the lock file once it is open (lockPath: "store: lock <name>: ...",
// for example ENOLCK where the file system has no lock service) is not
// ErrLockFile but ErrLockFailed (lockFailed, task 45 A), and neither is
// ErrLocked (the lock is held, without waiting) nor an error of
// filepath.Abs (task 44 A2, MR4).
func lockFileErr(err error) error { return &classified{kind: ErrLockFile, err: err} }

// lockFailed is the error of lockPath for err of fcntl on the open lock
// file path, other than a lock held elsewhere without waiting
// (ErrLocked): "store: lock <name>: <err>", as before task 45, marked as
// ErrLockFailed (backlog 113, task 45 A, L2 of the review of 44 A), so
// that the cause of a warning says that the lock cannot be taken instead
// of "Prüfung fehlgeschlagen". The text and everything errors.Is and
// errors.As find in it stay (classified). The same error of probeLock
// (CheckPeerLock) is not marked: no warning names it.
func lockFailed(path string, err error) error {
	return &classified{kind: ErrLockFailed, err: fmt.Errorf("store: lock %s: %w", filepath.Base(path), err)}
}

// openExistingLock opens the existing lock file path for reading and
// writing (task 20l point 3, F3 of the attack review of task 20i): with
// O_NOCTTY, so a terminal device in place of a lock file, or named by a
// symbolic link lock, does not become the controlling terminal of a
// process that has none, and with O_NONBLOCK, so the open of a FIFO
// does not wait for a peer; the record locks do not depend on it. After
// the open fstat must show a regular file; anything else is refused
// (ErrNotRegular) before it is locked. A missing path is the error of
// the open (fs.ErrNotExist). Every error is marked as ErrLockFile as
// well, with its text unchanged (lockFileErr).
func openExistingLock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOCTTY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, lockFileErr(err)
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, lockFileErr(err)
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, lockFileErr(fmt.Errorf("store: lock %s is %w", filepath.Base(path), ErrNotRegular))
	}
	return f, nil
}

// fcntlLock sets (typ F_RDLCK or F_WRLCK) or releases (F_UNLCK) the lock
// over the whole file of f.
func fcntlLock(f *os.File, typ int16, wait bool) error {
	lk := syscall.Flock_t{Type: typ, Whence: io.SeekStart} // Start 0, Len 0: the whole file
	cmd := cmdSetLk
	if wait {
		cmd = cmdSetLkW
	}
	for {
		err := syscall.FcntlFlock(f.Fd(), cmd, &lk)
		if err != syscall.EINTR {
			return err
		}
	}
}

// conflict reports whether a non-blocking lock failed because another
// holder has the file locked.
func conflict(err error) bool { return err == syscall.EAGAIN || err == syscall.EACCES }

// lockPath locks path (created if missing) exclusively or shared. Without
// wait it reports ErrLocked if the lock is held elsewhere. The returned
// function releases the lock; calling it twice is harmless.
func lockPath(path string, exclusive, wait bool) (func(), error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := reserve(path, wait); err != nil {
		return nil, err
	}
	f, err := openLockFile(path)
	if err != nil {
		unreserve(path)
		return nil, err
	}
	typ := int16(syscall.F_RDLCK)
	if exclusive {
		typ = syscall.F_WRLCK
	}
	if err := fcntlLock(f, typ, wait); err != nil {
		f.Close()
		unreserve(path)
		if !wait && conflict(err) {
			return nil, ErrLocked
		}
		return nil, lockFailed(path, err)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			fcntlLock(f, syscall.F_UNLCK, false)
			f.Close()
			unreserve(path)
		})
	}, nil
}

// lockFile takes an exclusive lock on path and waits for it.
func lockFile(path string) (func(), error) { return lockPath(path, true, true) }

// tryLockFile is lockFile without waiting (ErrLocked).
func tryLockFile(path string) (func(), error) { return lockPath(path, true, false) }

// probeLock tries to take an exclusive lock on the existing file path
// without waiting and releases it at once. It returns nil if the lock was
// free, ErrLocked if someone holds a lock on the file, fs.ErrNotExist if
// there is no such file and ErrNotRegular if it is no regular file
// (openExistingLock; every error of that is ErrLockFile as well).
func probeLock(path string) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if !ofdLocks && reserved(path) {
		// With process locks a second descriptor would neither conflict
		// with this process's own lock nor survive closing; the lock this
		// process holds is in force against every other process.
		return ErrLocked
	}
	f, err := openExistingLock(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := fcntlLock(f, syscall.F_WRLCK, false); err != nil {
		if conflict(err) {
			return ErrLocked
		}
		return fmt.Errorf("store: lock %s: %w", filepath.Base(path), err)
	}
	return fcntlLock(f, syscall.F_UNLCK, false)
}

// LockPath takes the exclusive record lock on path (created with mode
// FilePerm if missing) and waits for it, like LockMailbox. It is the lock
// of the transparency log (translog log/lock): every appender and the
// server when it writes a head hold it. The returned function releases
// the lock; calling it twice is harmless.
func LockPath(path string) (func(), error) { return lockFile(path) }
