package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"strings"
	"testing"
)

// testHybridKey derives a hybrid identity key from a seed filled with
// seedByte.
func testHybridKey(t *testing.T, seedByte byte, gen uint32) *HybridPrivateKey {
	t.Helper()
	var seed Seed
	for i := range seed {
		seed[i] = seedByte
	}
	k, err := DeriveUser(&seed).HybridIdentityKey(gen)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// allHybridDomains is the table of 3.7 plus the reserved short name note.
var allHybridDomains = append(append([]string(nil), domains[:]...), DomainNote)

// TestHybridSignatureConstruction checks the construction of 3.7 with
// the standard library directly: Ed25519 over M', then pure ML-DSA-65
// over M' with context "gomail/v1/hsig", deterministic, 3373 bytes.
func TestHybridSignatureConstruction(t *testing.T) {
	k := testHybridKey(t, 1, 1)
	pub := k.Public()
	body := []byte("signed bytes")
	for _, d := range allHybridDomains {
		sig, err := SignHybrid(k, d, body)
		if err != nil {
			t.Fatalf("%s: %v", d, err)
		}
		if len(sig) != 3373 || HybridSignatureSize != 3373 {
			t.Fatalf("%s: length %d", d, len(sig))
		}
		msg := append([]byte("gomail/v1/hsig/"+d+"\x00"), body...)
		if !ed25519.Verify(pub.Ed25519, msg, sig[:64]) {
			t.Fatalf("%s: Ed25519 part is not Ed25519(M')", d)
		}
		if err := mldsa.Verify(pub.MLDSA, msg, sig[64:], &mldsa.Options{Context: "gomail/v1/hsig"}); err != nil {
			t.Fatalf("%s: ML-DSA part is not ML-DSA-65(M', ctx): %v", d, err)
		}
		want, err := k.MLDSA.SignDeterministic(msg, &mldsa.Options{Context: "gomail/v1/hsig"})
		if err != nil || !bytes.Equal(want, sig[64:]) {
			t.Fatalf("%s: ML-DSA part is not deterministic: %v", d, err)
		}
		again, _ := SignHybrid(k, d, body)
		if !bytes.Equal(again, sig) {
			t.Fatalf("%s: signing again gives other bytes", d)
		}
		if !VerifyHybrid(pub, d, body, sig) {
			t.Fatalf("%s: valid signature rejected", d)
		}
		// Not under any other short name.
		for _, o := range allHybridDomains {
			if o != d && VerifyHybrid(pub, o, body, sig) {
				t.Fatalf("signature under %q verifies under %q", d, o)
			}
		}
	}
	if len(HybridContext) != 14 {
		t.Fatal("context length")
	}
	// M' differs from the message of the old form in the eleventh byte.
	if "gomail/v1/hsig/"[:10] != "gomail/v1/sig/"[:10] || "gomail/v1/hsig/"[10] == "gomail/v1/sig/"[10] {
		t.Fatal("prefixes")
	}
	// A hedged ML-DSA signature over M' verifies as well: the verifier does
	// not check determinism (3.7).
	msg := append([]byte("gomail/v1/hsig/epoch\x00"), body...)
	hedged, err := k.MLDSA.Sign(nil, msg, &mldsa.Options{Context: HybridContext})
	if err != nil {
		t.Fatal(err)
	}
	sig := append(ed25519.Sign(k.Ed25519, msg), hedged...)
	if !VerifyHybrid(pub, DomainEpoch, body, sig) {
		t.Fatal("hedged ML-DSA part rejected")
	}
}

// TestVerifyHybridRejects covers the negative cases of task 57 point 7
// for the signature itself.
func TestVerifyHybridRejects(t *testing.T) {
	k := testHybridKey(t, 2, 1)
	pub := k.Public()
	other := testHybridKey(t, 3, 1).Public()
	body := []byte("body")
	sig, err := SignHybrid(k, DomainCheckpoint, body)
	if err != nil {
		t.Fatal(err)
	}
	msg := append([]byte("gomail/v1/hsig/checkpoint\x00"), body...)
	oldMsg := append([]byte("gomail/v1/sig/checkpoint\x00"), body...)
	mlWith := func(m []byte, ctx string) []byte {
		s, err := k.MLDSA.SignDeterministic(m, &mldsa.Options{Context: ctx})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	flip := func(b []byte, i int) []byte {
		c := append([]byte(nil), b...)
		c[i] ^= 1
		return c
	}
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	cases := map[string]struct {
		pub  *HybridPublicKey
		d    string
		body []byte
		sig  []byte
	}{
		"length 3372":                  {pub, DomainCheckpoint, body, sig[:3372]},
		"length 3374":                  {pub, DomainCheckpoint, body, append(append([]byte(nil), sig...), 0)},
		"length 64":                    {pub, DomainCheckpoint, body, sig[:64]},
		"length 3309":                  {pub, DomainCheckpoint, body, sig[64:]},
		"empty":                        {pub, DomainCheckpoint, body, nil},
		"only Ed25519 part valid":      {pub, DomainCheckpoint, body, cat(sig[:64], flip(sig[64:], 100))},
		"only ML-DSA part valid":       {pub, DomainCheckpoint, body, cat(flip(sig[:64], 3), sig[64:])},
		"Ed25519 part zero":            {pub, DomainCheckpoint, body, cat(make([]byte, 64), sig[64:])},
		"ML-DSA part zero":             {pub, DomainCheckpoint, body, cat(sig[:64], make([]byte, 3309))},
		"rotated":                      {pub, DomainCheckpoint, body, cat(sig[3309:], sig[:3309])},
		"parts swapped (ML-DSA first)": {pub, DomainCheckpoint, body, cat(sig[64:], sig[:64])},
		"Ed25519 of the old form":      {pub, DomainCheckpoint, body, cat(ed25519.Sign(k.Ed25519, oldMsg), sig[64:])},
		"ML-DSA without context":       {pub, DomainCheckpoint, body, cat(sig[:64], mlWith(msg, ""))},
		"ML-DSA with other context":    {pub, DomainCheckpoint, body, cat(sig[:64], mlWith(msg, "gomail/v1/sig"))},
		"ML-DSA over the old message":  {pub, DomainCheckpoint, body, cat(sig[:64], mlWith(oldMsg, HybridContext))},
		"ML-DSA over the body alone":   {pub, DomainCheckpoint, body, cat(sig[:64], mlWith(body, HybridContext))},
		"other body":                   {pub, DomainCheckpoint, []byte("bodx"), sig},
		"other domain":                 {pub, DomainEpoch, body, sig},
		"unknown domain":               {pub, "checkpoints", body, sig},
		"empty domain":                 {pub, "", body, sig},
		"other key":                    {other, DomainCheckpoint, body, sig},
		"other Ed25519 key":            {&HybridPublicKey{Ed25519: other.Ed25519, MLDSA: pub.MLDSA}, DomainCheckpoint, body, sig},
		"other ML-DSA key":             {&HybridPublicKey{Ed25519: pub.Ed25519, MLDSA: other.MLDSA}, DomainCheckpoint, body, sig},
		"no ML-DSA key":                {&HybridPublicKey{Ed25519: pub.Ed25519}, DomainCheckpoint, body, sig},
		"zero ML-DSA key":              {&HybridPublicKey{Ed25519: pub.Ed25519, MLDSA: &mldsa.PublicKey{}}, DomainCheckpoint, body, sig},
		"short Ed25519 key":            {&HybridPublicKey{Ed25519: pub.Ed25519[:31], MLDSA: pub.MLDSA}, DomainCheckpoint, body, sig},
		"nil key":                      {nil, DomainCheckpoint, body, sig},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if VerifyHybrid(tc.pub, tc.d, tc.body, tc.sig) {
				t.Fatal("accepted")
			}
		})
	}
	// The Ed25519 part of a hybrid signature is no signature of the old
	// form, not even under the same key.
	for _, d := range domains {
		s, _ := SignHybrid(k, d, body)
		if Verify(pub.Ed25519, d, body, s[:64]) || Verify(pub.Ed25519, d, body, s) {
			t.Fatalf("%s: part of a hybrid signature verifies in the old form", d)
		}
		old, _ := Sign(k.Ed25519, d, body)
		if VerifyHybrid(pub, d, body, append(old, s[64:]...)) {
			t.Fatalf("%s: an old signature completed to a hybrid one", d)
		}
	}
	if !VerifyHybrid(pub, DomainCheckpoint, body, sig) {
		t.Fatal("sanity: the signature itself verifies")
	}
}

// TestSignHybridRejects: no signature with a malformed key or an unknown
// short name.
func TestSignHybridRejects(t *testing.T) {
	k := testHybridKey(t, 4, 1)
	for name, bad := range map[string]*HybridPrivateKey{
		"nil":            nil,
		"no ML-DSA":      {Ed25519: k.Ed25519},
		"zero ML-DSA":    {Ed25519: k.Ed25519, MLDSA: &mldsa.PrivateKey{}},
		"short Ed25519":  {Ed25519: k.Ed25519[:32], MLDSA: k.MLDSA},
		"no Ed25519":     {MLDSA: k.MLDSA},
		"long Ed25519":   {Ed25519: append(append([]byte(nil), k.Ed25519...), 0), MLDSA: k.MLDSA},
		"ML-DSA-44 key ": {Ed25519: k.Ed25519, MLDSA: mldsa44(t)},
	} {
		if s, err := SignHybrid(bad, DomainEpoch, nil); !errors.Is(err, ErrSignature) || s != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if bad.Public() != nil {
			t.Fatalf("%s: public key of an invalid key", name)
		}
	}
	for _, d := range []string{"", "Note", "notes", "note\x00", "gomail/v1/rec/epoch", "sig", "hsig", "ä"} {
		if s, err := SignHybrid(k, d, nil); !errors.Is(err, ErrDomain) || s != nil {
			t.Fatalf("domain %q: %v", d, err)
		}
	}
}

func mldsa44(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestNoteOnlyHybrid: the reserved short name note exists only in the
// hybrid form. Sign and Verify of the old form do not accept it, and it
// is no record domain (3.7, PLAN 17 "Umsetzung").
func TestNoteOnlyHybrid(t *testing.T) {
	k := testHybridKey(t, 5, 1)
	if DomainNote != "note" || KnownDomain(DomainNote) || !KnownHybridDomain(DomainNote) {
		t.Fatal("note must be a hybrid short name only")
	}
	if s, err := Sign(k.Ed25519, DomainNote, []byte("tree head")); !errors.Is(err, ErrDomain) || s != nil {
		t.Fatalf("Sign accepted note: %v", err)
	}
	msg := []byte("gomail/v1/sig/note\x00tree head")
	if Verify(k.Ed25519.Public().(ed25519.PublicKey), DomainNote, []byte("tree head"), ed25519.Sign(k.Ed25519, msg)) {
		t.Fatal("Verify accepted note")
	}
	if VerifyAs(SignerKey{Ed25519: k.Ed25519.Public().(ed25519.PublicKey)}, DomainNote, []byte("tree head"), ed25519.Sign(k.Ed25519, msg)) {
		t.Fatal("an Ed25519 signer signed note")
	}
	s, err := SignHybrid(k, DomainNote, []byte("tree head"))
	if err != nil || !VerifyHybrid(k.Public(), DomainNote, []byte("tree head"), s) {
		t.Fatalf("hybrid note: %v", err)
	}
	if !bytes.Equal(must(hybridMessage(DomainNote, []byte("x"))), []byte("gomail/v1/hsig/note\x00x")) {
		t.Fatal("M' of note")
	}
	// The hybrid short names are exactly the table plus note; no name
	// followed by NUL is a prefix of another.
	if len(allHybridDomains) != 15 {
		t.Fatal("15 hybrid short names")
	}
	for _, a := range allHybridDomains {
		if !KnownHybridDomain(a) || strings.Contains(a, "/") {
			t.Fatalf("%q", a)
		}
		for _, b := range allHybridDomains {
			if a != b && strings.HasPrefix(b+"\x00", a+"\x00") {
				t.Fatalf("%q and %q are not separated", a, b)
			}
		}
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// TestVerifyAsForm: the form of the signature follows from the signer.
// A hybrid signer accepts only a hybrid signature, an Ed25519 signer
// only an Ed25519 signature; neither is chosen by the signature length.
func TestVerifyAsForm(t *testing.T) {
	k := testHybridKey(t, 6, 1)
	pub := k.Public()
	body := []byte("b")
	hs, _ := SignHybrid(k, DomainEpoch, body)
	es, _ := Sign(k.Ed25519, DomainEpoch, body)
	hybrid := SignerKey{Ed25519: pub.Ed25519, MLDSA: pub.MLDSA}
	plain := SignerKey{Ed25519: pub.Ed25519}
	if !hybrid.IsHybrid() || plain.IsHybrid() || hybrid.SignatureSize() != 3373 || plain.SignatureSize() != 64 {
		t.Fatal("form of SignerKey")
	}
	if !VerifyAs(hybrid, DomainEpoch, body, hs) || !VerifyAs(plain, DomainEpoch, body, es) {
		t.Fatal("matching forms rejected")
	}
	if VerifyAs(hybrid, DomainEpoch, body, es) {
		t.Fatal("old signature accepted from a hybrid signer")
	}
	if VerifyAs(plain, DomainEpoch, body, hs) || VerifyAs(plain, DomainEpoch, body, hs[:64]) {
		t.Fatal("hybrid signature accepted from an Ed25519 signer")
	}
}

// TestHybridKeyHelpers: Public, Equal, NewHybridPublicKey and Zero.
func TestHybridKeyHelpers(t *testing.T) {
	k := testHybridKey(t, 7, 2)
	pub := k.Public()
	if len(pub.MLDSA.Bytes()) != MLDSAPublicKeySize || !pub.Equal(k.Public()) {
		t.Fatal("public key")
	}
	re, err := NewHybridPublicKey(pub.Ed25519, pub.MLDSA.Bytes())
	if err != nil || !re.Equal(pub) {
		t.Fatalf("NewHybridPublicKey: %v", err)
	}
	other := testHybridKey(t, 7, 3).Public()
	if pub.Equal(other) || pub.Equal(&HybridPublicKey{Ed25519: pub.Ed25519, MLDSA: other.MLDSA}) || pub.Equal(&HybridPublicKey{Ed25519: other.Ed25519, MLDSA: pub.MLDSA}) || pub.Equal(nil) {
		t.Fatal("Equal must compare both parts")
	}
	for name, in := range map[string][2][]byte{
		"short Ed25519": {pub.Ed25519[:31], pub.MLDSA.Bytes()},
		"short ML-DSA":  {pub.Ed25519, pub.MLDSA.Bytes()[:1951]},
		"long ML-DSA":   {pub.Ed25519, append(pub.MLDSA.Bytes(), 0)},
		"no ML-DSA":     {pub.Ed25519, nil},
	} {
		if p, err := NewHybridPublicKey(in[0], in[1]); err == nil || p != nil {
			t.Fatalf("%s accepted", name)
		}
	}
	k.Zero()
	if !bytes.Equal(k.Ed25519, make([]byte, 64)) || k.MLDSA != nil {
		t.Fatal("Zero")
	}
	var nilKey *HybridPrivateKey
	nilKey.Zero()
}
