package translog

import (
	"errors"
	"os"
	"testing"

	"github.com/tim-riep/go-mail/internal/store"
)

// Tests of task 64 (finding 63): view of an operator log reads tree.rec
// and runs refuse without log/lock; a finding of refuse is judged again
// under log/lock (lockedView).

// Messages of the two findings of refuse, unchanged by task 64.
const (
	msgEntryBeyond = "translog: log is inconsistent: an entry beyond the committed size exists (tree.rec rolled back?)"
	msgHeadBeyond  = "translog: log is inconsistent: a head beyond the committed size exists (tree.rec rolled back?)"
)

// setViewHook sets viewHook for the test and resets it at the end.
func setViewHook(t *testing.T, f func(step string)) {
	t.Helper()
	viewHook = f
	t.Cleanup(func() { viewHook = nil })
}

// TestOperatorViewConcurrentAppend: an appender of another process (here
// another operator log on the same data directory, with its own l.mu)
// commits after view read tree.rec: two appends leave an entry beyond
// the next index of the tree read, one append and a published head a
// head beyond its size. Neither is a rolled-back tree.rec: CheckPlatform,
// Lookup and LogKeys answer from the committed tree. The recheck holds
// log/lock (a try of the lock from this process fails at step "locked").
// viewHook makes the interleaving deterministic; in
// TestAddressAddParallelUnderLock (cmd/gomail-server) it is the
// CheckPlatform of one "address add" racing the Append of the others.
func TestOperatorViewConcurrentAppend(t *testing.T) {
	for _, tc := range []struct {
		name string
		head bool
	}{{"two appends, entry beyond", false}, {"one append and a head, head beyond", true}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, 3, 2)
			cert, err := e.st.ReadPlatformFile("admin-1.cert")
			if err != nil {
				t.Fatal(err)
			}
			reader := e.openOp() // another fileLog: the "address add" that checks
			checks := []struct {
				name string
				run  func() error
			}{
				{"CheckPlatform", func() error { return reader.CheckPlatform("admin-1.cert", cert) }},
				{"Lookup", func() error {
					es, err := reader.Lookup(KindPlatform, []byte("admin-1.cert"))
					if err == nil && len(es) != 1 {
						t.Errorf("Lookup: %d entries", len(es))
					}
					return err
				}},
				{"LogKeys", func() error { _, err := reader.LogKeys(); return err }},
			}
			for _, c := range checks {
				fired, locked := false, false
				setViewHook(t, func(step string) {
					switch step {
					case "tree":
						if fired {
							return
						}
						fired = true
						if tc.head {
							e.addresses(1)
							e.head()
						} else {
							e.addresses(2)
						}
					case "locked":
						locked = true
						unlock, err := store.LockFile(e.path(LockFile))
						if err == nil {
							unlock()
						}
						if !errors.Is(err, store.ErrLocked) {
							t.Errorf("%s: recheck without log/lock: %v", c.name, err)
						}
					}
				})
				err := c.run()
				viewHook = nil
				if !fired {
					t.Fatalf("%s: viewHook did not run", c.name)
				}
				if err != nil {
					t.Errorf("%s with a concurrent append: %v", c.name, err)
				}
				if !locked {
					t.Errorf("%s: no recheck under log/lock", c.name)
				}
			}
		})
	}
}

// TestOperatorViewRollbackUnderLock: a real rollback (tree.rec rolled
// back below an existing entry or below a published head) still fails
// Lookup, every Check method and Append with ErrConsistency after the
// recheck under log/lock, for a new process and for the one that saw the
// larger tree, with the messages of refuse unchanged.
func TestOperatorViewRollbackUnderLock(t *testing.T) {
	for _, tc := range []struct {
		name string
		head bool
		msg  string
	}{{"entry beyond the next index", false, msgEntryBeyond}, {"published head beyond the size", true, msgHeadBeyond}} {
		t.Run(tc.name, func(t *testing.T) {
			x := newShrinkFixture(t)
			e := x.e
			n := e.tree().Size
			e.addresses(2)
			if tc.head {
				e.head()
				// Only the head shows the rollback.
				if err := os.Remove(e.path(EntryPath(n + 1))); err != nil {
					t.Fatal(err)
				}
			}
			x.rollBack(t, n)
			locked := 0
			setViewHook(t, func(step string) {
				if step == "locked" {
					locked++
				}
			})
			restarted := e.openOp()
			x.allFail(t, "restarted", restarted)
			if locked == 0 {
				t.Fatal("no recheck under log/lock")
			}
			err := restarted.CheckPlatform("ingest-1.cert", x.cert)
			if err == nil || err.Error() != tc.msg {
				t.Fatalf("restarted: %v, want %q", err, tc.msg)
			}
			x.allFail(t, "running", e.op)
		})
	}
}

// TestOperatorViewLockUnavailable: if the recheck cannot take log/lock
// (here log/lock is a directory), the finding of refuse without the lock
// stands (fail closed), even where a concurrent append explains it; with
// the lock usable again the same check passes.
func TestOperatorViewLockUnavailable(t *testing.T) {
	e := newEnv(t, 3, 2)
	cert, err := e.st.ReadPlatformFile("admin-1.cert")
	if err != nil {
		t.Fatal(err)
	}
	reader := e.openOp()
	lock := e.path(LockFile)
	fired, locked := false, false
	setViewHook(t, func(step string) {
		switch step {
		case "tree":
			if fired {
				return
			}
			fired = true
			e.addresses(2)
			if err := os.Remove(lock); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(lock, 0o700); err != nil {
				t.Fatal(err)
			}
		case "locked":
			locked = true
		}
	})
	t.Cleanup(func() { os.Remove(lock) })
	err = reader.CheckPlatform("admin-1.cert", cert)
	if !fired {
		t.Fatal("viewHook did not run")
	}
	if !errors.Is(err, ErrConsistency) || err.Error() != msgEntryBeyond {
		t.Fatalf("CheckPlatform without log/lock: %v, want %q", err, msgEntryBeyond)
	}
	if locked {
		t.Fatal("recheck without log/lock")
	}
	viewHook = nil
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if err := reader.CheckPlatform("admin-1.cert", cert); err != nil {
		t.Fatalf("CheckPlatform with log/lock usable again: %v", err)
	}
}

// TestOperatorLockedViewState (Rev-64-1 N1): the state lockedView answers
// from is that of the tree read under log/lock, not that of the tree
// read without it. tree.rec is rolled back below two entries; after view
// read it without the lock, the hook writes the full tree back (as a
// "log repair" of another process would), so the recheck under the lock
// passes, and Lookup must see both entries of the full tree. A recheck
// that passes but answers from the tree read without the lock (getCur
// with the old tree) gives none.
func TestOperatorLockedViewState(t *testing.T) {
	x := newShrinkFixture(t)
	e := x.e
	n := e.tree().Size
	reader := e.openOp()
	e.addresses(2)
	full := e.tree()
	x.rollBack(t, n)
	fired, locked := false, false
	setViewHook(t, func(step string) {
		switch step {
		case "tree":
			if fired {
				return
			}
			fired = true
			if err := (&files{root: e.st.Root}).writeTree(full); err != nil {
				t.Fatal(err)
			}
		case "locked":
			locked = true
		}
	})
	es, err := reader.Lookup(KindAddress, []byte("grow@example.org"))
	if !fired || !locked {
		t.Fatalf("viewHook: tree %v, locked %v", fired, locked)
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 2 {
		t.Fatalf("Lookup: %d entries, want 2 (state of the tree read without the lock?)", len(es))
	}
}
