package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/store"
	"github.com/tim-riep/go-mail/internal/translog"
	"github.com/tim-riep/go-mail/internal/witness"
)

// Task 60 (P3b): until P4 every command of gomail-server refuses a
// hybrid pin (errHybridPin, by the form of the pin); witnesses.rec must
// have the form of the pin (errWitnessForm, the server does not start);
// witnesses are compared with both parts of their key; platform/ is
// compared with the full keys of the pin.

func srvML(t testing.TB, label string) *mldsa.PublicKey {
	t.Helper()
	s := sha256.Sum256([]byte("server test mldsa65 " + label))
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), s[:])
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}

// hybridOf returns p with ML-DSA keys on every identity and witness and
// field 9: the same Ed25519 keys in hybrid form.
func hybridOf(t testing.TB, p *store.PlatformPin) *store.PlatformPin {
	t.Helper()
	h := *p
	h.Identities = nil
	for _, id := range p.Identities {
		h.Identities = append(h.Identities, store.PlatformIdentity{Gen: id.Gen, Pub: id.Pub, PubMLDSA: srvML(t, "id"+string(rune('0'+id.Gen)))})
	}
	h.PubMLDSA = h.Identities[len(h.Identities)-1].PubMLDSA
	h.Witnesses = nil
	for _, w := range p.Witnesses {
		h.Witnesses = append(h.Witnesses, store.Witness{Name: w.Name, Pub: w.Pub, PubMLDSA: srvML(t, "w-"+w.Name)})
	}
	if _, err := h.Encode(); err != nil {
		t.Fatal(err)
	}
	return &h
}

func TestServerRefusesHybridPin(t *testing.T) {
	s := newLogSetup(t)
	hp := hybridOf(t, s.p)
	b, err := hp.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WriteFileAtomic(s.pin, b); err != nil {
		t.Fatal(err)
	}
	if _, err := readPinFile(s.pin); !errors.Is(err, errHybridPin) {
		t.Fatalf("readPinFile of a hybrid pin: %v", err)
	}
	if _, _, _, err := readPin(s.pin, s.st.Root); !errors.Is(err, errHybridPin) {
		t.Fatalf("readPin of a hybrid pin: %v", err)
	}
	// Every command that reads a pin (invite create reads none).
	want := errHybridPin.Error()
	s.startFails(t, "serve with a hybrid pin", want)
	ctx := context.Background()
	for name, args := range map[string][]string{
		"address add": s.addArgs("a@example.org", s.mbx),
		"log repair":  {"log", "repair", "--data", s.data, "--pin", s.pin},
		"init":        {"init", "--data", filepath.Join(s.dir, "fresh"), "--pin", s.pin},
	} {
		var out, errb bytes.Buffer
		if code := run(ctx, args, &out, &errb, nil); code == 0 || !strings.Contains(errb.String(), want) {
			t.Fatalf("%s with a hybrid pin: %d %s", name, code, errb.String())
		}
	}
	// A hybrid pin above 64 KiB (40 identities) is read (limit
	// store.MaxPinFile, 640 KiB) and refused by its form, not by its size.
	big := *hp
	big.Identities = nil
	for g := uint32(1); g <= 40; g++ {
		pub, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		big.Identities = append(big.Identities, store.PlatformIdentity{Gen: g, Pub: pub, PubMLDSA: srvML(t, fmt.Sprintf("big%d", g))})
	}
	last := big.Identities[len(big.Identities)-1]
	big.Gen, big.Pub, big.PubMLDSA = last.Gen, last.Pub, last.PubMLDSA
	bb, err := big.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if len(bb) <= store.MaxPinFileEd25519 {
		t.Fatalf("hybrid pin of %d bytes", len(bb))
	}
	bigPath := filepath.Join(s.dir, "big.pin")
	if err := store.WriteFileAtomic(bigPath, bb); err != nil {
		t.Fatal(err)
	}
	if _, err := readPinFile(bigPath); !errors.Is(err, errHybridPin) || errors.Is(err, store.ErrTooLarge) {
		t.Fatalf("readPinFile of a hybrid pin of %d bytes: %v", len(bb), err)
	}
	// openLogSide refuses a hybrid pin as well (defence in depth).
	if _, _, _, err := openLogSide(s.st, hp, nil, nil, nil, time.Minute, slog.New(slog.DiscardHandler)); !errors.Is(err, errHybridPin) {
		t.Fatalf("openLogSide with a hybrid pin: %v", err)
	}
	// identityKey never gives the Ed25519 part of a hybrid identity.
	ids, _ := translog.AnchorFromPin(hp)
	if _, err := identityKey(nil, ids, 1); !errors.Is(err, keys.ErrForm) {
		t.Fatalf("identityKey of a hybrid identity: %v", err)
	}
}

// TestWitnessesRecForm: a witnesses.rec whose form is not that of the
// pin stops the server (errWitnessForm); a list that differs only in an
// ML-DSA key differs from the pin; a difference in the members alone
// stays a warning.
func TestWitnessesRecForm(t *testing.T) {
	s := newLogSetup(t)
	hp := hybridOf(t, s.p)
	hw := &witness.Witnesses{Min: hp.MinWitnesses}
	for _, w := range hp.Witnesses {
		hw.List = append(hw.List, witness.Key{Name: w.Name, Pub: w.Pub, PubMLDSA: w.PubMLDSA})
	}
	hrec, err := hw.Encode()
	if err != nil {
		t.Fatal(err)
	}
	path := s.st.Path("platform", "witnesses.rec")
	if err := store.WriteFileAtomic(path, hrec); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readWitnesses(s.st, s.p); !errors.Is(err, errWitnessForm) {
		t.Fatalf("hybrid witnesses.rec under an Ed25519 pin: %v", err)
	}
	s.startFails(t, "hybrid witnesses.rec", errWitnessForm.Error())

	// The hybrid list read for a hybrid pin keeps its ML-DSA keys and is
	// the same; one ML-DSA key replaced makes it differ.
	got, differs, err := readWitnesses(s.st, hp)
	if err != nil || differs || !got.IsHybrid() || !got.List[0].PubMLDSA.Equal(hp.Witnesses[0].PubMLDSA) {
		t.Fatalf("hybrid witnesses.rec under a hybrid pin: %v %v", differs, err)
	}
	other := *hp
	other.Witnesses = append([]store.Witness(nil), hp.Witnesses...)
	other.Witnesses[0].PubMLDSA = srvML(t, "other")
	if _, differs, err := readWitnesses(s.st, &other); err != nil || !differs {
		t.Fatalf("witnesses.rec that differs only in an ML-DSA key: %v %v", differs, err)
	}
	// An Ed25519 witnesses.rec under a hybrid pin: also the wrong form.
	ew := &witness.Witnesses{Min: s.p.MinWitnesses}
	for _, w := range s.p.Witnesses {
		ew.List = append(ew.List, witness.Key{Name: w.Name, Pub: w.Pub})
	}
	erec, err := ew.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WriteFileAtomic(path, erec); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readWitnesses(s.st, hp); !errors.Is(err, errWitnessForm) {
		t.Fatalf("Ed25519 witnesses.rec under a hybrid pin: %v", err)
	}
	if _, differs, err := readWitnesses(s.st, s.p); err != nil || differs {
		t.Fatalf("Ed25519 witnesses.rec under its pin: %v %v", differs, err)
	}
	// sameWitnessSet (init --witnesses) compares both parts.
	if sameWitnessSet(hw, ew) || sameWitnessSet(ew, hw) || !sameWitnessSet(hw, hw) {
		t.Fatal("sameWitnessSet ignores the ML-DSA key")
	}
	hw2 := &witness.Witnesses{Min: hw.Min, List: append([]witness.Key(nil), hw.List...)}
	hw2.List[0].PubMLDSA = srvML(t, "other")
	if sameWitnessSet(hw, hw2) {
		t.Fatal("sameWitnessSet of lists that differ only in an ML-DSA key")
	}
}

// TestCheckPlatformPinFullKey: platform/identity-<g>.pub and
// identity-<g>.succ are compared with the full key of the pin's
// identity list (store.PlatformPubMatches; both parts of a succession).
func TestCheckPlatformPinFullKey(t *testing.T) {
	s := newLogSetup(t)
	hp := hybridOf(t, s.p)
	id := hp.Identities[0]
	pubPath := s.st.Path("platform", "identity-1.pub")
	if err := checkPlatformPin(s.st, s.p); err != nil {
		t.Fatal(err)
	}
	full := append(append([]byte(nil), id.Pub...), id.PubMLDSA.Bytes()...)
	for name, c := range map[string]struct {
		pin  *store.PlatformPin
		data []byte
		ok   bool
	}{
		"Ed25519 pin, Ed25519 .pub":        {s.p, id.Pub, true},
		"Ed25519 pin, hybrid .pub":         {s.p, full, false},
		"hybrid pin, hybrid .pub":          {hp, full, true},
		"hybrid pin, Ed25519 .pub":         {hp, id.Pub, false},
		"hybrid pin, other ML-DSA in .pub": {hp, append(append([]byte(nil), id.Pub...), srvML(t, "x").Bytes()...), false},
	} {
		if err := store.WriteFileAtomic(pubPath, c.data); err != nil {
			t.Fatal(err)
		}
		err := checkPlatformPin(s.st, c.pin)
		if c.ok != (err == nil) || (!c.ok && !errors.Is(err, translog.ErrMismatch)) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// identity-1.pub of the hybrid form for the hybrid pins below.
	if err := store.WriteFileAtomic(pubPath, full); err != nil {
		t.Fatal(err)
	}
	// A succession identity-2.succ of a pin that lists generation 2
	// must name both parts of the listed key (the signature is the log's
	// business; checkPlatformPin compares the named key).
	seed, err := keys.NewSeed(nil)
	if err != nil {
		t.Fatal(err)
	}
	root := keys.DerivePlatform(seed)
	defer root.Zero()
	prev, err := root.HybridIdentityKey(1)
	if err != nil {
		t.Fatal(err)
	}
	next, err := root.HybridIdentityKey(2)
	if err != nil {
		t.Fatal(err)
	}
	np := next.Public()
	hp2 := *hp
	hp2.Gen, hp2.Pub, hp2.PubMLDSA = 2, np.Ed25519, np.MLDSA
	hp2.Identities = append(append([]store.PlatformIdentity(nil), hp.Identities...), store.PlatformIdentity{Gen: 2, Pub: np.Ed25519, PubMLDSA: np.MLDSA})
	edSucc, err := keys.NewPlatformSuccession(prev.Ed25519, 2, np.Ed25519, 0)
	if err != nil {
		t.Fatal(err)
	}
	succPath := s.st.Path("platform", "identity-2.succ")
	for name, c := range map[string]struct {
		succ func() (*keys.PlatformSuccession, error)
		ok   bool
	}{
		"both parts": {func() (*keys.PlatformSuccession, error) {
			return keys.NewHybridPlatformSuccession(prev, 2, np, 0)
		}, true},
		"other ML-DSA": {func() (*keys.PlatformSuccession, error) {
			return keys.NewHybridPlatformSuccession(prev, 2, &keys.HybridPublicKey{Ed25519: np.Ed25519, MLDSA: srvML(t, "y")}, 0)
		}, false},
		"Ed25519 only": {func() (*keys.PlatformSuccession, error) { return edSucc, nil }, false},
	} {
		sc, err := c.succ()
		if err != nil {
			t.Fatal(err)
		}
		data, err := sc.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.WriteFileAtomic(succPath, data); err != nil {
			t.Fatal(err)
		}
		err = checkPlatformPin(s.st, &hp2)
		if c.ok != (err == nil) || (!c.ok && !errors.Is(err, translog.ErrMismatch)) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}
