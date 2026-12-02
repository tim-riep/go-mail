package client_test

import (
	"errors"
	"fmt"
	"syscall"
	"testing"

	"github.com/tim-riep/go-mail/internal/client"
	"github.com/tim-riep/go-mail/internal/store"
)

// marked45a is err marked as kind for errors.Is, with the text of err and
// err as its Unwrap, as the store marks errors (store.ErrLockFailed for
// an error of fcntl in lockPath, store.ErrLockFile for one of the lock
// file). An error of fcntl on a lock file (ENOLCK on a file system
// without a lock service) cannot be made in a test.
type marked45a struct{ kind, err error }

func (e marked45a) Error() string        { return e.err.Error() }
func (e marked45a) Unwrap() error        { return e.err }
func (e marked45a) Is(target error) bool { return target == e.kind }

// lockErr45a is the error of store lockPath for errno of fcntl on the
// lock of a mailbox, marked as kind (nil: not marked, as before task 45).
func lockErr45a(errno syscall.Errno, kind error) error {
	err := fmt.Errorf("store: lock lock: %w", errno)
	if kind == nil {
		return err
	}
	return marked45a{kind: kind, err: err}
}

// TestWarnCauseLockFailed (backlog 113, task 45 A, L2 of the review of
// 44 A): an error of fcntl on a lock file that could be opened
// (store.ErrLockFailed) has the cause "Sperre nicht möglich"; the same
// error without the mark has "Prüfung fehlgeschlagen" as before task 45,
// and a cause of the step around it (errResign, store.ErrChain) wins. A
// lock file that cannot be used keeps "Sperrdatei nicht verwendbar".
func TestWarnCauseLockFailed(t *testing.T) {
	const (
		lockFailed = "Sperre nicht möglich"
		lockFile   = "Sperrdatei nicht verwendbar"
		failed     = "Prüfung fehlgeschlagen"
	)
	resign := client.WarnCause(client.ErrResign)
	chain := client.WarnCause(store.ErrChain)
	if resign == lockFailed || chain == lockFailed || resign == failed || chain == failed {
		t.Fatalf("causes %q %q", resign, chain)
	}
	for _, c := range []struct {
		name string
		err  error
		want string
	}{
		{"ENOLCK", lockErr45a(syscall.ENOLCK, store.ErrLockFailed), lockFailed},
		{"EDEADLK", lockErr45a(syscall.EDEADLK, store.ErrLockFailed), lockFailed},
		{"ENOLCK without the mark", lockErr45a(syscall.ENOLCK, nil), failed},
		{"EACCES without the mark", lockErr45a(syscall.EACCES, nil), failed},
		{"lock file", lockErr45a(syscall.ENXIO, store.ErrLockFile), lockFile},
		{"resign", fmt.Errorf("%w: %w", client.ErrResign, lockErr45a(syscall.ENOLCK, store.ErrLockFailed)), resign},
		{"chain", fmt.Errorf("%w: epoch 2: %w", store.ErrChain, lockErr45a(syscall.ENOLCK, store.ErrLockFailed)), chain},
		{"joined", errors.Join(errors.New("x"), lockErr45a(syscall.ENOLCK, store.ErrLockFailed)), lockFailed},
	} {
		if got := client.WarnCause(c.err); got != c.want {
			t.Errorf("%s (%v): %q, want %q", c.name, c.err, got, c.want)
		}
	}
}

// TestFoldersWarningLock (task 45 A; task 44 A2 for store.ErrLockFile):
// the warning of inbox for an error of folders.gml. A lock that cannot be
// taken (store.ErrLockFailed) on the lock of the mailbox, while
// folders.gml is signed again, names the lock and not folders.gml as
// invalid, as for a lock file that cannot be used; without the mark it
// is "ist ungültig: Prüfung fehlgeschlagen." as before task 45, and the
// warning for a lock file that cannot be used is that of task 44 A2
// (lockWarning in unreadable44a_linux_test.go, there through List).
func TestFoldersWarningLock(t *testing.T) {
	id, err := store.NewID(nil)
	if err != nil {
		t.Fatal(err)
	}
	mb := id.String()
	for _, c := range []struct {
		name string
		err  error
		want string
	}{
		{"lock failed", lockErr45a(syscall.ENOLCK, store.ErrLockFailed),
			"WARNUNG: folders.gml von " + mb + " war von einer widerrufenen Generation signiert und wurde nicht neu signiert: die Sperre auf mailboxes/" + mb + "/lock ist nicht möglich."},
		{"lock file", lockErr45a(syscall.ENXIO, store.ErrLockFile),
			"WARNUNG: folders.gml von " + mb + " war von einer widerrufenen Generation signiert und wurde nicht neu signiert: die Sperrdatei mailboxes/" + mb + "/lock ist nicht verwendbar."},
		{"without the mark", lockErr45a(syscall.ENOLCK, nil),
			"WARNUNG: folders.gml von " + mb + " ist ungültig: Prüfung fehlgeschlagen."},
		{"not found", fmt.Errorf("x: %w", store.ErrNotFound),
			"WARNUNG: folders.gml von " + mb + " ist ungültig: Datei fehlt."},
	} {
		if got := client.FoldersWarning(id, c.err); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
