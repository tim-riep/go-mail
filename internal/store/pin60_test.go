package store

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/rec"
)

// Task 60 (P3b): the hybrid pin (version 1.5, PLAN 3.8, D96 to D98).

// pinMLDSA returns a fixed ML-DSA-65 public key for label.
func pinMLDSA(t testing.TB, label string) *mldsa.PublicKey {
	t.Helper()
	s := sha256.Sum256([]byte("store test pin mldsa65 " + label))
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), s[:])
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}

// hybridTestPin returns a valid hybrid pin of generation 2 with three
// witnesses.
func hybridTestPin(t testing.TB) *PlatformPin {
	p := testPin(pinKey(2))
	p.Gen, p.PubMLDSA = 2, pinMLDSA(t, "id2")
	p.Identities = []PlatformIdentity{{Gen: 1, Pub: pinKey(1), PubMLDSA: pinMLDSA(t, "id1")}, {Gen: 2, Pub: pinKey(2), PubMLDSA: p.PubMLDSA}}
	p.Witnesses = []Witness{
		{Name: "w1", Pub: pinKey(201), PubMLDSA: pinMLDSA(t, "w1")},
		{Name: "w2", Pub: pinKey(202), PubMLDSA: pinMLDSA(t, "w2")},
		{Name: "w3", Pub: pinKey(203), PubMLDSA: pinMLDSA(t, "w3")},
	}
	p.MinWitnesses = 2
	return p
}

// rawPin encodes p without any check of Encode.
func rawPin(p *PlatformPin) []byte {
	ws := []*rec.Record{}
	for _, w := range p.Witnesses {
		wr := rec.New(WitnessSchema).SetString(1, w.Name).SetBytes(2, w.Pub)
		if w.PubMLDSA != nil {
			wr.SetBytes(3, w.PubMLDSA.Bytes())
		}
		ws = append(ws, wr)
	}
	ids := []*rec.Record{}
	for _, id := range p.Identities {
		ir := rec.New(PlatformIdentitySchema).SetU32(1, id.Gen).SetBytes(2, id.Pub)
		if id.PubMLDSA != nil {
			ir.SetBytes(3, id.PubMLDSA.Bytes())
		}
		ids = append(ids, ir)
	}
	r := rec.New(PlatformPinSchema).SetU32(1, p.Gen).SetBytes(2, p.Pub).SetU8(3, 1).
		SetString(4, p.Origin).SetList(5, ws).SetU32(6, uint32(p.MinWitnesses)).SetList(8, ids)
	if p.PubMLDSA != nil {
		r.SetBytes(9, p.PubMLDSA.Bytes())
	}
	b, err := r.Encode()
	if err != nil {
		return nil
	}
	return b
}

func TestPinHybrid(t *testing.T) {
	p := hybridTestPin(t)
	b := mustEncode(t, p)
	if !bytes.Equal(rawPin(p), b) {
		t.Fatal("rawPin differs from Encode")
	}
	d, err := DecodePlatformPin(b)
	if err != nil {
		t.Fatal(err)
	}
	if !d.IsHybrid() || !d.Key().IsHybrid() || !d.PubMLDSA.Equal(p.PubMLDSA) || !d.Identities[0].PubMLDSA.Equal(p.Identities[0].PubMLDSA) ||
		!d.Witnesses[2].PubMLDSA.Equal(p.Witnesses[2].PubMLDSA) || !d.Identities[1].Key().IsHybrid() || !bytes.Equal(mustEncode(t, d), b) {
		t.Fatal("round trip of a hybrid pin")
	}
	// A pin without ML-DSA keys keeps its encoding: no field 9 and no
	// field 3 (TestPinSize in translog compares the whole encoding with
	// the schema from before 1.5).
	ed := testPin(pinKey(1))
	if ed.IsHybrid() || ed.Key().IsHybrid() || bytes.Contains(mustEncode(t, ed), p.PubMLDSA.Bytes()[:16]) {
		t.Fatal("pin without ML-DSA keys")
	}

	// All or nothing (3.8): every violation on Encode and on Decode.
	other := pinMLDSA(t, "other")
	for name, c := range map[string]struct {
		f    func(x *PlatformPin)
		form bool
	}{
		"field 9 missing":             {func(x *PlatformPin) { x.PubMLDSA = nil }, true},
		"identity without field 3":    {func(x *PlatformPin) { x.Identities[0].PubMLDSA = nil }, true},
		"current without field 3":     {func(x *PlatformPin) { x.Identities[1].PubMLDSA = nil }, true},
		"witness without field 3":     {func(x *PlatformPin) { x.Witnesses[1].PubMLDSA = nil }, true},
		"only field 9":                {func(x *PlatformPin) { *x = *testPin(pinKey(1)); x.PubMLDSA = other }, true},
		"only a witness field 3":      {func(x *PlatformPin) { *x = *testPin(pinKey(1)); x.Witnesses[0].PubMLDSA = other }, true},
		"field 9 not the current key": {func(x *PlatformPin) { x.PubMLDSA = other }, false},
		"field 9 the older key":       {func(x *PlatformPin) { x.PubMLDSA = x.Identities[0].PubMLDSA }, false},
		"identities share ML-DSA":     {func(x *PlatformPin) { x.Identities[0].PubMLDSA = x.PubMLDSA }, false},
		"witnesses share ML-DSA":      {func(x *PlatformPin) { x.Witnesses[2].PubMLDSA = x.Witnesses[0].PubMLDSA }, false},
		"witnesses share Ed25519":     {func(x *PlatformPin) { x.Witnesses[2].Pub = x.Witnesses[0].Pub }, false},
	} {
		x := hybridTestPin(t)
		x.Identities = append([]PlatformIdentity(nil), x.Identities...)
		x.Witnesses = append([]Witness(nil), x.Witnesses...)
		c.f(x)
		_, err := x.Encode()
		if !errors.Is(err, ErrRecord) || errors.Is(err, keys.ErrForm) != c.form {
			t.Errorf("%s: encoded (%v), keys.ErrForm expected: %v", name, err, c.form)
		}
		raw := rawPin(x)
		if raw == nil {
			t.Fatalf("%s: not encodable", name)
		}
		_, err = DecodePlatformPin(raw)
		if !errors.Is(err, ErrRecord) || errors.Is(err, keys.ErrForm) != c.form {
			t.Errorf("%s: decoded (%v), keys.ErrForm expected: %v", name, err, c.form)
		}
	}
	// Field 3 and 9 of the wrong length are refused by the schema.
	ml := p.PubMLDSA.Bytes()
	if _, err := DecodePlatformPin(bytes.Replace(b, ml, ml[:100], 1)); err == nil {
		t.Fatal("short field 9")
	}
	// CheckPinForm with the parts of a pin.
	if err := CheckPinForm(p.PubMLDSA, p.Identities, p.Witnesses); err != nil {
		t.Fatal(err)
	}
	if err := CheckPinForm(nil, ed.Identities, ed.Witnesses); err != nil {
		t.Fatal(err)
	}
	if err := CheckPinForm(nil, p.Identities, nil); !errors.Is(err, keys.ErrForm) {
		t.Fatal(err)
	}
	if !SameMLDSAPub(nil, nil) || SameMLDSAPub(p.PubMLDSA, nil) || SameMLDSAPub(nil, p.PubMLDSA) || SameMLDSAPub(p.PubMLDSA, other) ||
		!SameMLDSAPub(p.PubMLDSA, pinMLDSA(t, "id2")) {
		t.Fatal("SameMLDSAPub")
	}
}

// TestPinSizeByForm (3.8): the read limit MaxPinFile (640 KiB) holds the
// largest hybrid pin; a pin without ML-DSA keys stays bounded by
// MaxPinFileEd25519 (64 KiB), checked after decoding and on Encode.
func TestPinSizeByForm(t *testing.T) {
	if MaxPinFile != 640<<10 || MaxPinFileEd25519 != 64<<10 {
		t.Fatal("pin limits")
	}
	p := &PlatformPin{Gen: MaxPinIdentities, Pub: pinKey(1), Origin: strings.Repeat("o", MaxOrigin), MinWitnesses: MaxPinWitnesses}
	for g := uint32(1); g <= MaxPinIdentities; g++ {
		id := PlatformIdentity{Gen: g, Pub: pinKeyN(g), PubMLDSA: pinMLDSA(t, fmt.Sprintf("id%d", g))}
		p.Identities = append(p.Identities, id)
	}
	last := p.Identities[len(p.Identities)-1]
	p.Pub, p.PubMLDSA = last.Pub, last.PubMLDSA
	for i := 0; i < MaxPinWitnesses; i++ {
		p.Witnesses = append(p.Witnesses, Witness{Name: strings.Repeat(string(rune('a'+i)), 64), Pub: pinKey(byte(200 + i)),
			PubMLDSA: pinMLDSA(t, fmt.Sprintf("w%d", i))})
	}
	for i := 0; i < MaxPinRevoked; i++ {
		p.Revoked = append(p.Revoked, PlatformRevoked{Role: KeyRoleIngest, Gen: uint32(i + 1), AtSize: MaxCheckpointSize, AtTime: 1 << 62})
	}
	b := mustEncode(t, p)
	t.Logf("largest hybrid pin: %d bytes, read limit %d", len(b), MaxPinFile)
	if len(b) <= MaxPinFileEd25519 || len(b) > MaxPinFile {
		t.Fatalf("largest hybrid pin of %d bytes", len(b))
	}
	path := filepath.Join(t.TempDir(), "identity-256.pin")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if d, err := ReadPlatformPin(path); err != nil || !d.IsHybrid() || len(d.Identities) != MaxPinIdentities {
		t.Fatalf("ReadPlatformPin of the largest hybrid pin: %v", err)
	}
	// Between the two limits a file is read and judged by its content.
	junk := filepath.Join(t.TempDir(), "junk.pin")
	if err := os.WriteFile(junk, make([]byte, MaxPinFileEd25519+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPlatformPin(junk); err == nil || errors.Is(err, ErrTooLarge) {
		t.Fatalf("file of %d bytes: %v", MaxPinFileEd25519+1, err)
	}
	// No pin without ML-DSA keys reaches 64 KiB within the schema
	// (TestPinSize in translog: 62,264 bytes at most), so the limit of
	// that form is checked on the size directly.
	ed := testPin(pinKey(1))
	if err := ed.checkPinSize(MaxPinFileEd25519 + 1); !errors.Is(err, ErrRecord) {
		t.Fatalf("pin without ML-DSA keys above MaxPinFileEd25519: %v", err)
	}
	if err := ed.checkPinSize(MaxPinFileEd25519); err != nil {
		t.Fatal(err)
	}
	if err := p.checkPinSize(MaxPinFile); err != nil {
		t.Fatal(err)
	}
}

// pinKeyN returns a distinct Ed25519 key for every n.
func pinKeyN(n uint32) ed25519.PublicKey {
	seed := make([]byte, ed25519.SeedSize)
	seed[0], seed[1], seed[2] = byte(n), byte(n>>8), 0x5a
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
}
