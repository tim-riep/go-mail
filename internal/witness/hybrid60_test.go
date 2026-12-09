package witness

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/tim-riep/go-mail/internal/rec"
	"github.com/tim-riep/go-mail/internal/translog"
)

// Task 60 (P3b): witnesses.rec carries field 3 (the ML-DSA-65 key of a
// hybrid witness); a list is hybrid entirely or not at all, no part of a
// key repeats, and (since P6) a hybrid key gives only a hybrid verifier.

func mlKey(t testing.TB, label string) *mldsa.PublicKey {
	t.Helper()
	s := sha256.Sum256([]byte("witness test mldsa65 " + label))
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), s[:])
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}

func edKey(b byte) ed25519.PublicKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
}

func hybridList(t testing.TB) *Witnesses {
	return &Witnesses{Min: 2, List: []Key{
		{Name: "w1", Pub: edKey(1), PubMLDSA: mlKey(t, "1")},
		{Name: "w2", Pub: edKey(2), PubMLDSA: mlKey(t, "2")},
		{Name: "w3", Pub: edKey(3), PubMLDSA: mlKey(t, "3")},
	}}
}

func TestWitnessesHybrid(t *testing.T) {
	w := hybridList(t)
	b, err := w.Encode()
	if err != nil {
		t.Fatal(err)
	}
	d, err := DecodeWitnesses(b)
	if err != nil {
		t.Fatal(err)
	}
	if !d.IsHybrid() || len(d.List) != 3 || !d.List[1].Same(w.List[1]) || !d.List[2].PubMLDSA.Equal(w.List[2].PubMLDSA) {
		t.Fatal("round trip of a hybrid witnesses.rec")
	}
	if again, err := d.Encode(); err != nil || !bytes.Equal(again, b) {
		t.Fatal("hybrid witnesses.rec not byte-identical")
	}
	ed := &Witnesses{Min: 1, List: []Key{{Name: "w1", Pub: edKey(1)}}}
	if ed.IsHybrid() {
		t.Fatal("Ed25519 list reported hybrid")
	}
	for name, f := range map[string]func(x *Witnesses){
		"mixed, first Ed25519": func(x *Witnesses) { x.List[0].PubMLDSA = nil },
		"mixed, last Ed25519":  func(x *Witnesses) { x.List[2].PubMLDSA = nil },
		"shared ML-DSA part":   func(x *Witnesses) { x.List[2].PubMLDSA = x.List[0].PubMLDSA },
		"shared Ed25519 part":  func(x *Witnesses) { x.List[2].Pub = x.List[0].Pub },
		"same name":            func(x *Witnesses) { x.List[2].Name = "w1" },
		"Ed25519 list, one ML": func(x *Witnesses) { x.List[0].PubMLDSA, x.List[1].PubMLDSA = nil, nil },
	} {
		x := hybridList(t)
		f(x)
		if _, err := x.Encode(); !errors.Is(err, ErrWitnesses) {
			t.Errorf("%s: encoded (%v)", name, err)
		}
		// Decoding applies the same rules.
		if _, err := DecodeWitnesses(rawWitnesses(t, x)); !errors.Is(err, ErrWitnesses) {
			t.Errorf("%s: decoded (%v)", name, err)
		}
	}
	// Key.Same compares the name and both parts of the key.
	a := w.List[0]
	for name, o := range map[string]Key{
		"other ML-DSA":  {Name: a.Name, Pub: a.Pub, PubMLDSA: mlKey(t, "x")},
		"no ML-DSA":     {Name: a.Name, Pub: a.Pub},
		"other Ed25519": {Name: a.Name, Pub: edKey(9), PubMLDSA: a.PubMLDSA},
		"other name":    {Name: "w9", Pub: a.Pub, PubMLDSA: a.PubMLDSA},
	} {
		if a.Same(o) || o.Same(a) {
			t.Fatalf("Same with %s", name)
		}
	}
	if !a.Same(Key{Name: a.Name, Pub: bytes.Clone(a.Pub), PubMLDSA: mlKey(t, "1")}) || !ed.List[0].Same(Key{Name: "w1", Pub: edKey(1)}) {
		t.Fatal("Same of equal keys")
	}
	// Since P6 a hybrid witness has a hybrid verifier only, never one of
	// its Ed25519 part.
	hv, err := a.Verifier()
	if err != nil {
		t.Fatalf("Verifier of a hybrid witness: %v", err)
	}
	if edv, err := translog.NewWitnessVerifier(a.Name, a.Pub); err != nil || edv.KeyHash() == hv.KeyHash() {
		t.Fatalf("Verifier of a hybrid witness in Ed25519 form: %v", err)
	}
	v, err := ed.List[0].Verifier()
	if err != nil {
		t.Fatal(err)
	}
	ref, err := translog.NewWitnessVerifier("w1", edKey(1))
	if err != nil || v.KeyHash() != ref.KeyHash() {
		t.Fatal("Verifier of an Ed25519 witness")
	}
}

// rawWitnesses encodes w without the checks of Encode.
func rawWitnesses(t testing.TB, w *Witnesses) []byte {
	t.Helper()
	list := make([]*rec.Record, 0, len(w.List))
	for _, k := range w.List {
		r := rec.New(WitnessSchema).SetString(1, k.Name).SetBytes(2, k.Pub)
		if k.PubMLDSA != nil {
			r.SetBytes(3, k.PubMLDSA.Bytes())
		}
		list = append(list, r)
	}
	b, err := rec.New(WitnessesSchema).SetList(1, list).SetU32(2, uint32(w.Min)).Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
