//go:build linux

package client_test

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/tim-riep/go-mail/internal/client"
	"github.com/tim-riep/go-mail/internal/store"
)

// causeSystem is the cause a warning names for an error of the system on
// the open or read of epoch.rec, folders.gml or an index segment (backlog
// 113, task 44 A; before task 44 it was "Prüfung fehlgeschlagen"). The
// tests of this file check nothing else that changed with task 44: with
// this constant set back to "Prüfung fehlgeschlagen" and lockWarning to
// the warnings before it (see there) they pass on the code before it
// (1d01c60), so the errors, the results and the other warnings are the
// same.
const causeSystem = "Datei nicht lesbar"

// replaceBySocket puts a socket in place of the file p: made under
// another name and renamed over p. An open of it fails with ENXIO.
func replaceBySocket(t *testing.T, p string) {
	t.Helper()
	tmp := p + ".sock"
	if err := syscall.Mknod(tmp, syscall.S_IFSOCK|0o600, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, p); err != nil {
		t.Fatal(err)
	}
}

// replaceByLoop puts a symbolic link to itself in place of the file p:
// an open of it fails with ELOOP.
func replaceByLoop(t *testing.T, p string) {
	t.Helper()
	tmp := p + ".loop"
	if err := os.Symlink(filepath.Base(p), tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, p); err != nil {
		t.Fatal(err)
	}
}

// unreadableKinds are the entries put in place of a file, with the error
// of the system on its open.
var unreadableKinds = []struct {
	name    string
	replace func(*testing.T, string)
	errno   syscall.Errno
	text    string
}{
	{"socket", replaceBySocket, syscall.ENXIO, "no such device or address"},
	{"loop", replaceByLoop, syscall.ELOOP, "too many levels of symbolic links"},
}

// sameWarnings fails unless got is want.
func sameWarnings(t *testing.T, stage string, got, want []string) {
	t.Helper()
	onlyIDs(t, got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s: warnings\n%q\nwant\n%q", stage, got, want)
	}
}

// TestEpochRecUnreadableCause (backlog 113, task 44 A): a socket (ENXIO)
// or a symbolic link to itself (ELOOP) in place of epochs/1/epoch.rec.
// List fails as before, with the same error and the same warnings; the
// first names the cause causeSystem.
func TestEpochRecUnreadableCause(t *testing.T) {
	for _, kind := range unreadableKinds {
		t.Run(kind.name, func(t *testing.T) {
			f := newFixture(t)
			f.deliver(t, "s1", "b1")
			c := f.u.Client
			kind.replace(t, f.env.Store.EpochFile(f.mbx, 1))
			f.env.Warnings.Take()
			mb := f.mbx.String()
			for _, stage := range []string{"list", "list again"} {
				_, err := c.List(f.mbx, store.ID{})
				if err == nil || err.Error() != "client: epoch keys not available: no epoch of "+mb+" with access" {
					t.Fatalf("%s: %v", stage, err)
				}
				sameWarnings(t, stage, f.env.Warnings.Take(), []string{
					"WARNUNG: Epochenkette von " + mb + " bricht bei Epoche 1 ab: " + causeSystem + ".",
					"WARNUNG: Epoche 4 von " + mb + " fehlt oder ist ungültig, war aber bereits gesehen.",
					"WARNUNG: folders.gml von " + mb + " ist ungültig: Epochenschlüssel nicht verfügbar.",
				})
			}
		})
	}
}

// TestFoldersUnreadableCause (backlog 113, task 44 A): a socket or a
// symbolic link to itself in place of folders.gml of the newest epoch.
// List and Search fail as before, with the error of the open (its text
// and errno) and the warning "folders.gml von <id> ist ungültig" with
// the cause causeSystem.
func TestFoldersUnreadableCause(t *testing.T) {
	for _, kind := range unreadableKinds {
		t.Run(kind.name, func(t *testing.T) {
			f := newFixture(t)
			f.deliver(t, "s1", "b1")
			c := f.u.Client
			mbx, err := f.env.Store.ReadMailbox(f.mbx)
			if err != nil {
				t.Fatal(err)
			}
			p := f.env.Store.FoldersFile(f.mbx, mbx.Epoch)
			kind.replace(t, p)
			f.env.Warnings.Take()
			want := []string{"WARNUNG: folders.gml von " + f.mbx.String() + " ist ungültig: " + causeSystem + "."}
			_, err = c.List(f.mbx, store.ID{})
			if !errors.Is(err, kind.errno) || err.Error() != "open "+p+": "+kind.text {
				t.Fatalf("list: %v", err)
			}
			sameWarnings(t, "list", f.env.Warnings.Take(), want)
			_, err = c.Search(f.mbx, "from:s@x.example", client.SearchOptions{})
			if !errors.Is(err, kind.errno) || err.Error() != "open "+p+": "+kind.text {
				t.Fatalf("search: %v", err)
			}
			sameWarnings(t, "search", f.env.Warnings.Take(), want)
		})
	}
}

// TestUnreadableCauseEACCES (backlog 113, task 44 A): epoch.rec,
// folders.gml and an index segment the client may not read (mode 000,
// EACCES on the open). The warnings name the cause causeSystem; List
// and Search fail or leave the segment out as before. It runs only
// where a file with mode 000 gives EACCES, that is without
// CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH; as root it is skipped (run
// it once with setpriv --bounding-set=-dac_override,-dac_read_search,
// as TestUnprocessedMailEACCES).
func TestUnreadableCauseEACCES(t *testing.T) {
	probe := filepath.Join(t.TempDir(), "probe")
	if err := os.WriteFile(probe, []byte("x"), 0); err != nil {
		t.Fatal(err)
	}
	if fh, err := os.Open(probe); !errors.Is(err, syscall.EACCES) {
		if err == nil {
			fh.Close()
		}
		t.Skipf("a file with mode 000 gives no EACCES here (%v): the process may read it anyway (CAP_DAC_OVERRIDE or CAP_DAC_READ_SEARCH, as root)", err)
	}
	f := newFixture(t)
	m := f.deliver(t, "s1", "b1")
	c := f.u.Client
	if n, err := c.Index(f.mbx); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if got := search(t, c, f.mbx, "from:s@x.example", ""); got != "s1" {
		t.Fatalf("search before: %q", got)
	}
	f.env.Warnings.Take()
	mb := f.mbx.String()
	denied := func(p string, run func()) {
		t.Helper()
		if err := os.Chmod(p, 0); err != nil {
			t.Fatal(err)
		}
		run()
		if err := os.Chmod(p, 0o660); err != nil {
			t.Fatal(err)
		}
	}
	refs, err := f.env.Store.ListIndexSegments(f.mbx, m.Epoch)
	if err != nil || len(refs) != 1 {
		t.Fatalf("segments %v %v", refs, err)
	}
	r := refs[0]
	denied(f.env.Store.IndexSegmentFile(f.mbx, m.Epoch, r.Device, r.Seq), func() {
		if got := search(t, c, f.mbx, "from:s@x.example", ""); got != "" {
			t.Fatalf("search without the segment: %q", got)
		}
		sameWarnings(t, "segment", f.env.Warnings.Take(), []string{
			"WARNUNG: Indexsegment " + r.Device.String() + "-" + itoa(r.Seq) + " der Epoche " + itoa(uint64(m.Epoch)) + " von " + mb + " wird ignoriert: " + causeSystem + ".",
		})
	})
	mbx, err := f.env.Store.ReadMailbox(f.mbx)
	if err != nil {
		t.Fatal(err)
	}
	folders := f.env.Store.FoldersFile(f.mbx, mbx.Epoch)
	denied(folders, func() {
		if _, err := c.List(f.mbx, store.ID{}); !errors.Is(err, syscall.EACCES) || err.Error() != "open "+folders+": permission denied" {
			t.Fatalf("list without folders.gml: %v", err)
		}
		sameWarnings(t, "folders.gml", f.env.Warnings.Take(), []string{
			"WARNUNG: folders.gml von " + mb + " ist ungültig: " + causeSystem + ".",
		})
	})
	denied(f.env.Store.EpochFile(f.mbx, 1), func() {
		if _, err := c.List(f.mbx, store.ID{}); err == nil || err.Error() != "client: epoch keys not available: no epoch of "+mb+" with access" {
			t.Fatalf("list without epoch.rec: %v", err)
		}
		sameWarnings(t, "epoch.rec", f.env.Warnings.Take(), []string{
			"WARNUNG: Epochenkette von " + mb + " bricht bei Epoche 1 ab: " + causeSystem + ".",
			"WARNUNG: Epoche 4 von " + mb + " fehlt oder ist ungültig, war aber bereits gesehen.",
			"WARNUNG: folders.gml von " + mb + " ist ungültig: Epochenschlüssel nicht verfügbar.",
		})
	})
	if got := search(t, c, f.mbx, "from:s@x.example", ""); got != "s1" {
		t.Fatalf("search after: %q", got)
	}
	sameWarnings(t, "after", f.env.Warnings.Take(), nil)
}

// itoa is the decimal form of n.
func itoa(n uint64) string { return strconv.FormatUint(n, 10) }

// lockWarning is the warning of List and Search when folders.gml, valid
// and checked before but signed by a revoked generation, is not signed
// again because the lock file mailboxes/<mb>/lock cannot be used
// (backlog 113, task 44 A point 3 and Nacharbeit 44 A2, L1). Before
// task 44 it was "WARNUNG: folders.gml von <mb> ist ungültig: Datei
// nicht lesbar." for a lock file that is no regular file (the FIFO),
// which pointed at folders.gml, and "... ist ungültig: Prüfung
// fehlgeschlagen." for any other (the socket); with 44 A alone "... ist
// ungültig: Sperrdatei nicht verwendbar.", although folders.gml is valid.
func lockWarning(mb string) string {
	return "WARNUNG: folders.gml von " + mb + " war von einer widerrufenen Generation signiert und wurde nicht neu signiert: die Sperrdatei mailboxes/" + mb + "/lock ist nicht verwendbar."
}

// TestFoldersLockFileCause (backlog 113, task 44 A point 3, Nacharbeit
// 44 A2): folders.gml of the newest epoch is signed by bob's generation
// 1, which alice checked before bob moved to generation 2 (as in
// TestDeviceLostFoldersTakeoverOnce). Alice's List takes it over and
// signs it again under the mailbox lock (resignFolders); a FIFO
// (store.ErrNotRegular) or a socket (ENXIO on the open) in place of the
// lock file fails that, and Search, as before, with the same error, and
// the warning is lockWarning: it names the lock file, not folders.gml as
// invalid or unreadable. Without them the next List takes the file over.
func TestFoldersLockFileCause(t *testing.T) {
	f := newFixture(t)
	bob := f.env.NewUser("bob")
	f.env.Clock.Advance(time.Hour)
	f.env.Share(f.u, f.mbx, bob, client.ShareOptions{})
	list, err := bob.Client.Folders(f.mbx)
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.NewID(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.Client.SetFolders(f.mbx, append(list, store.Folder{ID: id, Name: "Archiv"})); err != nil {
		t.Fatal(err)
	}
	if err := f.u.Client.Sync(); err != nil {
		t.Fatal(err)
	}
	f.env.Rotate(bob)
	f.env.Clock.Advance(time.Minute)
	c := f.env.Reopen(f.u)
	lock := filepath.Join(f.env.Store.MailboxDir(f.mbx), "lock")
	fifo := lock + ".fifo"
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(fifo, lock); err != nil {
		t.Fatal(err)
	}
	f.env.Warnings.Take()
	_, err = c.List(f.mbx, store.ID{})
	if !errors.Is(err, store.ErrNotRegular) || err.Error() != "store: lock lock is not a regular file" {
		t.Fatalf("list with a FIFO as the lock: %v", err)
	}
	sameWarnings(t, "fifo", f.env.Warnings.Take(), []string{lockWarning(f.mbx.String())})
	replaceBySocket(t, lock)
	_, err = c.List(f.mbx, store.ID{})
	if !errors.Is(err, syscall.ENXIO) || errors.Is(err, store.ErrNotRegular) || err.Error() != "open "+lock+": no such device or address" {
		t.Fatalf("list with a socket as the lock: %v", err)
	}
	sameWarnings(t, "socket", f.env.Warnings.Take(), []string{lockWarning(f.mbx.String())})
	_, err = c.Search(f.mbx, "from:s@x.example", client.SearchOptions{})
	if !errors.Is(err, syscall.ENXIO) || err.Error() != "open "+lock+": no such device or address" {
		t.Fatalf("search with a socket as the lock: %v", err)
	}
	sameWarnings(t, "search", f.env.Warnings.Take(), []string{lockWarning(f.mbx.String())})
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if _, err := c.List(f.mbx, store.ID{}); err != nil {
		t.Fatalf("list after: %v", err)
	}
	mbx, err := f.env.Store.ReadMailbox(f.mbx)
	if err != nil {
		t.Fatal(err)
	}
	sameWarnings(t, "after", f.env.Warnings.Take(), []string{
		"Hinweis: folders.gml der Epoche " + itoa(uint64(mbx.Epoch)) + " von " + f.mbx.String() + " war von einer widerrufenen Generation signiert; sie wurde übernommen und neu signiert.",
	})
}
