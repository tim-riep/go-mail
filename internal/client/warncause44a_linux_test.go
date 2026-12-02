//go:build linux

package client_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/tim-riep/go-mail/internal/client"
	"github.com/tim-riep/go-mail/internal/store"
)

// TestWarnCauseSystem (backlog 113, task 44 A): errors of the system as
// the store returns them. One on the open or read of a file that
// store.ReadFileLimited reads (store.ErrUnreadable: a socket, ENXIO, and
// /proc/self/mem, EIO on the read) has the cause "Datei nicht lesbar";
// the same error without the sentinel had "Prüfung fehlgeschlagen" and
// still has it. An error of a lock file (store.ErrLockFile: a FIFO, also
// store.ErrNotRegular, a socket, a directory) has the cause
// "Sperrdatei nicht verwendbar", which names the lock file; a lock file
// that is no regular file had "Datei nicht lesbar". Both cases come
// after every other cause: errResign and store.ErrChain around them win.
func TestWarnCauseSystem(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "sock")
	if err := syscall.Mknod(sock, syscall.S_IFSOCK|0o600, 0); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "dir")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	read := func(p string) error {
		_, err := store.ReadFileLimited(p, store.MaxRecordFile)
		if !errors.Is(err, store.ErrUnreadable) {
			t.Fatalf("%s: %v", p, err)
		}
		return err
	}
	lock := func(p string) error {
		unlock, err := store.LockPath(p)
		if err == nil {
			unlock()
		}
		if !errors.Is(err, store.ErrLockFile) {
			t.Fatalf("lock %s: %v", p, err)
		}
		return err
	}
	const (
		unreadable = "Datei nicht lesbar"
		lockFile   = "Sperrdatei nicht verwendbar"
		failed     = "Prüfung fehlgeschlagen"
	)
	resign := client.WarnCause(client.ErrResign)
	chain := client.WarnCause(store.ErrChain)
	for _, c := range []struct {
		name string
		err  error
		want string
	}{
		{"socket", read(sock), unreadable},
		{"read", read("/proc/self/mem"), unreadable},
		{"socket without the sentinel", errors.Unwrap(read(sock)), failed},
		{"read without the sentinel", errors.Unwrap(read("/proc/self/mem")), failed},
		{"lock fifo", lock(fifo), lockFile},
		{"lock socket", lock(sock), lockFile},
		{"lock dir", lock(sub), lockFile},
		{"lock fifo without the sentinel", errors.Unwrap(lock(fifo)), unreadable},
		{"lock socket without the sentinel", errors.Unwrap(lock(sock)), failed},
		{"resign socket", fmt.Errorf("%w: %w", client.ErrResign, read(sock)), resign},
		{"resign lock", fmt.Errorf("%w: %w", client.ErrResign, lock(fifo)), resign},
		{"chain socket", fmt.Errorf("%w: epoch 1: %w", store.ErrChain, read(sock)), chain},
		{"chain lock", fmt.Errorf("%w: epoch 1: %w", store.ErrChain, lock(fifo)), chain},
	} {
		if got := client.WarnCause(c.err); got != c.want {
			t.Errorf("%s (%v): %q, want %q", c.name, c.err, got, c.want)
		}
	}
	if resign == failed || chain == failed || resign == unreadable || chain == unreadable {
		t.Fatalf("causes %q %q", resign, chain)
	}
}
