package client

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/store"
	"github.com/tim-riep/go-mail/internal/translog"
)

// Task 62 (P6): the reference head of state.json is read with the limit
// of the form of the pin (Entwurf 2.14), never with one taken from the
// note.
func TestHeadFromNoteLimit(t *testing.T) {
	h := &translog.Head{Origin: "gomail-test", Size: 3, Hash: sha256.Sum256([]byte("62")), Time: 1_800_000_000_000}
	text, err := h.Text()
	if err != nil {
		t.Fatal(err)
	}
	// A note of n bytes: the text, the blank line and one long line.
	note := func(n int) []byte {
		msg := append(bytes.Clone(text), "\n— x "...)
		msg = append(msg, bytes.Repeat([]byte("A"), n-len(msg)-1)...)
		return append(msg, '\n')
	}
	for _, c := range []struct {
		size   int
		hybrid bool
		ok     bool
	}{
		{translog.MaxHeadNote, false, true},
		{translog.MaxHeadNote + 1, false, false},
		{translog.MaxHeadNote + 1, true, true},
		{translog.MaxHeadNoteHybrid, true, true},
		{translog.MaxHeadNoteHybrid + 1, true, false},
	} {
		msg := note(c.size)
		if len(msg) != c.size {
			t.Fatalf("note of %d bytes, want %d", len(msg), c.size)
		}
		got, err := headFromNote(msg, c.hybrid)
		if c.ok && (err != nil || got.Size != 3 || got.Hash != h.Hash) {
			t.Errorf("%d bytes, hybrid %v: %v", c.size, c.hybrid, err)
		}
		if !c.ok && !errors.Is(err, ErrLog) {
			t.Errorf("%d bytes, hybrid %v: %v", c.size, c.hybrid, err)
		}
	}
}

// TestOpenLogHeadLimit: openLog reads the reference head of state.json
// with the limit of the form of cfg.Pin. A head of 20 KiB is read under
// a hybrid pin (whatever the empty data directory then says), and is a
// damaged reference head under an Ed25519 pin. openLog lies below the
// lock of hybrid pins until P7b (checkReader, TestHybridPinLocked), so
// the limit is tested here, on the level below the entry points.
func TestOpenLogHeadLimit(t *testing.T) {
	h := &translog.Head{Origin: "gomail-test", Size: 3, Hash: sha256.Sum256([]byte("62")), Time: 1_800_000_000_000}
	text, err := h.Text()
	if err != nil {
		t.Fatal(err)
	}
	msg := append(bytes.Clone(text), "\n— x "...)
	msg = append(msg, bytes.Repeat([]byte("A"), 20<<10-len(msg)-1)...)
	msg = append(msg, '\n')
	st, err := store.Init(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	ed := &store.PlatformPin{Gen: 1, Pub: edPub60(1), Origin: "gomail-test", MinWitnesses: 1,
		Witnesses:  []store.Witness{{Name: "w1", Pub: edPub60(2)}},
		Identities: []store.PlatformIdentity{{Gen: 1, Pub: edPub60(1)}}}
	for _, c := range []struct {
		pin    *store.PlatformPin
		hybrid bool
	}{{hybridPin60(t), true}, {ed, false}} {
		cfg := &Config{Pin: c.pin, Store: st, Dir: t.TempDir()}
		lc, err := openLog(cfg, &state{Log: &logMemory{Head: string(msg)}}, false)
		lc.close()
		t.Logf("hybrid pin %v: %v", c.hybrid, err)
		damaged := err != nil && errors.Is(err, ErrLog) && strings.Contains(err.Error(), "damaged reference head")
		if damaged == c.hybrid {
			t.Errorf("hybrid pin %v, head of %d bytes: %v", c.hybrid, len(msg), err)
		}
	}
}

// TestHybridPinLocked: until P7b every entry point of the client refuses
// a hybrid pin (errHybridPin, keys.ErrForm) before it touches the client
// directory; an Ed25519 pin passes the check as before.
func TestHybridPinLocked(t *testing.T) {
	st, err := store.Init(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	locked := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, errHybridPin) || !errors.Is(err, keys.ErrForm) {
			t.Errorf("%s under a hybrid pin: %v", name, err)
		}
	}
	dir := filepath.Join(t.TempDir(), "client")
	cfg := Config{Dir: dir, Store: st, Pin: hybridPin60(t)}
	c := cfg
	locked("checkReader", c.checkReader())
	c = cfg
	locked("check", c.check())
	_, err = Open(cfg, []byte("passphrase"))
	locked("Open", err)
	_, err = KeygenWithOptions(cfg, []byte("passphrase"), nil, KeygenOptions{})
	locked("Keygen", err)
	_, err = Register(cfg, store.ID{})
	locked("Register", err)
	_, err = Restore(cfg, RestoreOptions{}, []byte("passphrase"))
	locked("Restore", err)
	_, err = DeviceLost(cfg, []byte("passphrase"), nil)
	locked("DeviceLost", err)
	_, err = RecoverRead(cfg, store.ID{}, nil)
	locked("RecoverRead", err)
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("client directory touched under a hybrid pin: %v", err)
	}
	ed := &store.PlatformPin{Gen: 1, Pub: edPub60(1), Origin: "gomail-test", MinWitnesses: 1,
		Witnesses:  []store.Witness{{Name: "w1", Pub: edPub60(2)}},
		Identities: []store.PlatformIdentity{{Gen: 1, Pub: edPub60(1)}}}
	c = Config{Store: st, Pin: ed}
	if err := c.checkReader(); err != nil {
		t.Fatalf("Ed25519 pin: %v", err)
	}
}
