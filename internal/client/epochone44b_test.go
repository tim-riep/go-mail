package client_test

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tim-riep/go-mail/internal/client"
	"github.com/tim-riep/go-mail/internal/store"
	"github.com/tim-riep/go-mail/internal/translog"
)

// Tests of task 44 package B (backlog 39, S89): the texts for a head
// epoch that can never be logged. For epoch 1 there is no predecessor
// whose members could replace it, so the remedy of the other epochs
// ("share, revoke oder sync") is not named; what is accepted, rejected
// or written is pinned by TestLogUnloggableEpochOneNotHealed.

// The remedy for a head epoch n > 1 (healHead), in the warning and in
// the error of a reader.
const (
	remedyWarning = "ein Mitglied behebt das mit share, revoke oder sync"
	remedyError   = "a member repairs it with share, revoke or sync"
)

// TestLogUnloggableEpochOneTexts: the mailbox of
// TestLogUnloggableEpochOneNotHealed, epoch 1 signed by alice's revoked
// generation 1 and put into the data directory by someone with write
// access. A change (share), a reader that returns the error of the chain
// (SetFlags) and a reader that does not (List) each warn that epoch 1 is
// not loggable, that no member can repair it (share, revoke and sync do
// not help), that the cause is usually a write to the data directory (a
// mailbox created as usual logs epoch 1 before its files get there) and
// rarely a lost log entry or user.rec, and what the operator checks,
// naming the mailbox directory; the warning is pinned in full (task
// 45B). None names the remedy of the other epochs. The reader's error
// says the same and still is store.ErrChain and the error of an
// unloggable head. The results are those of today.
func TestLogUnloggableEpochOneTexts(t *testing.T) {
	f := newFixture(t)
	id := plantUnloggableEpochOne(t, f)
	c := f.env.Reopen(f.u)
	f.env.Warnings.Take()
	epochOneWarned := func(name string) {
		t.Helper()
		warnings := f.env.Warnings.Take()
		warningWith(t, warnings,
			fmt.Sprintf("WARNUNG: Epoche 1 von %s ist nicht loggbar (sie verletzt eine Regel des Transparenzlogs und kann nie eingetragen werden); ", id)+
				"da sie keine Vorgängerin hat, deren Mitglieder sie ersetzen könnten, hilft weder share noch revoke noch sync: das Postfach ist so nicht reparierbar. "+
				"Ursache ist in aller Regel ein Schreibzugriff ins Datenverzeichnis "+
				"(ein regulär angelegtes Postfach trägt Epoche 1 ins Log ein, bevor seine Dateien dorthin kommen), "+
				"seltener ein verlorener Logeintrag oder eine fehlende oder ungültige user.rec des Signierers. "+
				fmt.Sprintf("Zu prüfen (Betreiber): wer in mailboxes/%s/ geschrieben hat und ob die user.rec des Signierers fehlt oder ungültig ist.", id))
		warningWith(t, warnings, fmt.Sprintf("WARNUNG: Epochenkette von %s bricht bei Epoche 1 ab:", id))
		noWarningWith(t, warnings, "behebt das")
		if t.Failed() {
			t.Fatalf("%s: warnings", name)
		}
	}
	for run := 0; run < 2; run++ {
		if _, err := c.Share(id, f.env.NewUser(fmt.Sprintf("bob%d", run)).ID, client.ShareOptions{}); !errors.Is(err, store.ErrChain) || !strings.Contains(err.Error(), "no epochs") {
			t.Fatalf("share: %v", err)
		}
		epochOneWarned("share")
		var mail store.ID
		rand.Read(mail[:])
		_, err := c.SetFlags(id, mail, []string{"seen"}, nil)
		if !errors.Is(err, store.ErrChain) || !errors.Is(err, client.ErrUnloggableHead) || !errors.Is(err, client.ErrUnloggableEpochOne) {
			t.Fatalf("flag: %v", err)
		}
		for _, part := range []string{
			"epoch 1: client: no member can repair the first epoch (it has no predecessor; ",
			"share, revoke and sync do not help; the operator checks the cause, ",
			"usually a write to the data directory, rarely a lost log entry ",
			"or a missing or invalid user.rec of the signer); it can never be logged: ",
		} {
			if !strings.Contains(err.Error(), part) {
				t.Fatalf("flag: %q not in %v", part, err)
			}
		}
		if strings.Contains(err.Error(), remedyError) {
			t.Fatalf("flag: the remedy of epoch n > 1 in %v", err)
		}
		epochOneWarned("flag")
		if _, err := c.List(id, store.ID{}); !errors.Is(err, store.ErrChain) && !errors.Is(err, client.ErrWrap) {
			t.Fatalf("list: %v", err)
		}
		epochOneWarned("list")
		c = f.env.Reopen(f.u)
		f.env.Warnings.Take()
	}
}

// TestLogUnloggableHeadTextsAfterOne: for an unloggable head epoch
// n > 1 the texts stay those with the remedy of a member (healHead); the
// texts of epoch 1 do not appear. The planted epoch has a wrong
// prev_hash (ErrOrder for good), as in TestLogUnloggableHeadNonMember.
// It is epoch 2 of a mailbox with only epoch 1 and the epoch after the
// head of the mailbox of the fixture (task 45B): for n == 2 the error of
// the chain at the end of the reader's error names epoch 1 ("epoch 2
// does not name epoch 1"), so there "epoch 1" is looked for only in the
// text before it; for n > 2 the whole error must not name epoch 1
// (task 45B2).
func TestLogUnloggableHeadTextsAfterOne(t *testing.T) {
	t.Run("epoch 2", func(t *testing.T) { unloggableHeadTextsAfterOne(t, true) })
	t.Run("after the head", func(t *testing.T) { unloggableHeadTextsAfterOne(t, false) })
}

// unloggableHeadTextsAfterOne is TestLogUnloggableHeadTextsAfterOne
// for epoch 2 of a mailbox with only epoch 1 (second) or for the epoch
// after the head of the mailbox of the fixture. CreateMailbox adds a
// supply of epochs after epoch 1; a mailbox finished at the next start
// (resumeMailboxes) has none, so its head is epoch 1.
func unloggableHeadTextsAfterOne(t *testing.T, second bool) {
	f := newFixture(t)
	if second {
		client.SetCrashHook(t, func(p string) bool { return p == "mailbox-logged" })
		if _, err := f.u.Client.CreateMailbox("B"); !errors.Is(err, client.ErrCrashed) {
			t.Fatal(err)
		}
		client.SetCrashHook(t, nil)
		copies := newMailboxCopies(t, f.u.Dir)
		if len(copies) != 1 {
			t.Fatalf("copies %v", copies)
		}
		f.mbx = copies[0]
		f.env.Reopen(f.u)
	}
	f.env.Clock.Advance(time.Minute)
	ks := f.env.Keystore(f.u)
	defer ks.Zero()
	var other [32]byte
	rand.Read(other[:])
	planted := beyondEpoch(t, f, func(e *store.Epoch) { e.PrevHash = other }, ks.Identity)
	if _, err := f.env.LogOperator().Append(translog.KindEpoch, planted); !errors.Is(err, translog.ErrOrder) {
		t.Fatalf("planted epoch: %v", err)
	}
	n := headOf(t, f.env, f.mbx) + 1
	if n < 2 || second != (n == 2) {
		t.Fatalf("head %d", n-1)
	}
	if err := store.MkdirAll(f.env.Store.EpochDir(f.mbx, n)); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteFileAtomic(f.env.Store.EpochFile(f.mbx, n), planted); err != nil {
		t.Fatal(err)
	}
	mrec, err := f.env.Store.ReadMailbox(f.mbx)
	if err != nil {
		t.Fatal(err)
	}
	mrec.Epoch = n
	if err := f.env.Store.WriteMailbox(mrec); err != nil {
		t.Fatal(err)
	}
	c := f.env.Reopen(f.u)
	f.env.Warnings.Take()
	var mail store.ID
	rand.Read(mail[:])
	_, err = c.SetFlags(f.mbx, mail, []string{"seen"}, nil)
	if err == nil {
		t.Fatal("flag: no error")
	}
	// The error of the chain that ends the reader's error (from
	// checkEpoch) names epoch n-1; for n == 2 "epoch 1" is looked for
	// only in the text up to it, for n > 2 in the whole error.
	head := fmt.Sprintf("epoch %d: client: the head epoch can never be logged; %s: ", n, remedyError)
	before, _, ok := strings.Cut(err.Error(), head)
	if !errors.Is(err, store.ErrChain) || !errors.Is(err, client.ErrUnloggableHead) || !ok {
		t.Fatalf("flag: %v", err)
	}
	text := err.Error()
	if n == 2 {
		text = before + head
	}
	if errors.Is(err, client.ErrUnloggableEpochOne) || epochOneWord.MatchString(text) ||
		strings.Contains(err.Error(), "first epoch") || strings.Contains(err.Error(), "predecessor") {
		t.Fatalf("flag: the text of epoch 1 in %v", err)
	}
	warnings := f.env.Warnings.Take()
	warningWith(t, warnings, fmt.Sprintf("WARNUNG: Epoche %d von %s ist nicht loggbar (sie verletzt eine Regel des Transparenzlogs und kann nie eingetragen werden); %s.", n, f.mbx, remedyWarning))
	noWarningWith(t, warnings, "nicht reparierbar")
	noWarningWith(t, warnings, "Schreibzugriff")
	noWarningWith(t, warnings, "Zu prüfen (Betreiber)")
}

// epochOneWord matches "epoch 1" as a number of its own, not as the start of
// "epoch 10" to "epoch 19".
var epochOneWord = regexp.MustCompile(`\bepoch 1\b`)

// plantUnloggableEpochOne makes the mailbox of
// TestLogUnloggableEpochOneNotHealed: alice prepares a mailbox
// (CreateMailbox stopped before the log entry), the copy is taken away,
// her generation 1, which signed epoch 1, is revoked, and the files of
// the copy are put into the data directory. Append refuses epoch 1 with
// ErrOrder.
func plantUnloggableEpochOne(t *testing.T, f *fixture) store.ID {
	t.Helper()
	client.SetCrashHook(t, func(p string) bool { return p == "mailbox-copy" })
	if _, err := f.u.Client.CreateMailbox("U"); !errors.Is(err, client.ErrCrashed) {
		t.Fatal(err)
	}
	client.SetCrashHook(t, nil)
	copies := newMailboxCopies(t, f.u.Dir)
	if len(copies) != 1 {
		t.Fatalf("copies %v", copies)
	}
	id := copies[0]
	stolen := filepath.Join(f.env.Base, "stolen44b")
	if err := os.Rename(filepath.Join(f.u.Dir, "new-mailboxes", id.String()), stolen); err != nil {
		t.Fatal(err)
	}
	f.env.Clock.Advance(time.Minute)
	if gen := f.env.DeviceLost(f.u); gen != 2 {
		t.Fatal(gen)
	}
	for _, w := range []struct{ path, name string }{
		{f.env.Store.WrapFile(id, 1, f.u.ID), "wrap"},
		{f.env.Store.FoldersFile(id, 1), "folders.gml"},
		{f.env.Store.EpochFile(id, 1), "epoch.rec"},
		{f.env.Store.MailboxFile(id), "mailbox.rec"},
	} {
		if err := store.MkdirAll(filepath.Dir(w.path)); err != nil {
			t.Fatal(err)
		}
		if err := store.WriteFileAtomic(w.path, mustRead(t, filepath.Join(stolen, w.name))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.env.LogOperator().Append(translog.KindEpoch, mustRead(t, filepath.Join(stolen, "epoch.rec"))); !errors.Is(err, translog.ErrOrder) {
		t.Fatalf("epoch 1 signed by the revoked generation: %v", err)
	}
	return id
}
