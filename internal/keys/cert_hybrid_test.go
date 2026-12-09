package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"errors"
	"strings"
	"testing"

	"github.com/tim-riep/go-mail/internal/rec"
)

// hybridUser derives the hybrid root of a user from a seed filled with
// seedByte.
func hybridUser(t *testing.T, seedByte byte) (*UserRoot, *HybridPrivateKey) {
	t.Helper()
	var seed Seed
	for i := range seed {
		seed[i] = seedByte
	}
	u := DeriveUser(&seed)
	root, err := u.HybridRootKey()
	if err != nil {
		t.Fatal(err)
	}
	return u, root
}

func hybridGenCert(t *testing.T, u *UserRoot, root *HybridPrivateKey, gen uint32) *GenerationCert {
	t.Helper()
	id, err := u.HybridIdentityKey(gen)
	if err != nil {
		t.Fatal(err)
	}
	uw, err := u.UnwrapKey(gen)
	if err != nil {
		t.Fatal(err)
	}
	uh, err := u.UnwrapKeyHybrid(gen)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewHybridGenerationCert(root, gen, id.Public(), uw.PublicKey(), uh.PublicKey(), 1_761_400_000_000+int64(gen))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func signerOf(k *HybridPrivateKey) SignerKey {
	p := k.Public()
	return SignerKey{Ed25519: p.Ed25519, MLDSA: p.MLDSA}
}

func edSigner(k *HybridPrivateKey) SignerKey {
	return SignerKey{Ed25519: k.Ed25519.Public().(ed25519.PublicKey)}
}

// TestHybridGenerationCert: round trip, field layout, size and the form
// rules of 3.8 for user-gen.
func TestHybridGenerationCert(t *testing.T) {
	u, root := hybridUser(t, 21)
	rs := signerOf(root)
	c1 := hybridGenCert(t, u, root, 1)
	c2 := hybridGenCert(t, u, root, 2)
	if !c1.IsHybrid() || len(c1.Signature) != HybridSignatureSize || c2.Revokes != 1 {
		t.Fatal("hybrid generation")
	}
	if err := c1.VerifyBy(rs); err != nil {
		t.Fatal(err)
	}
	enc, err := c1.Encode()
	if err != nil {
		t.Fatal(err)
	}
	// Size of 2.1 (PQ-ENTWURF): 6675 bytes for generation 1, 6684 from 2.
	enc2, _ := c2.Encode()
	if len(enc) != 6675 || len(enc2) != 6684 {
		t.Fatalf("sizes %d, %d", len(enc), len(enc2))
	}
	dec, err := DecodeGenerationCert(enc)
	if err != nil {
		t.Fatal(err)
	}
	if re, _ := dec.Encode(); !bytes.Equal(re, enc) {
		t.Fatal("re-encoding differs")
	}
	if err := dec.VerifyBy(rs); err != nil {
		t.Fatal(err)
	}
	if !dec.IsHybrid() || !dec.IdentityMLDSAPub.Equal(c1.IdentityMLDSAPub) || !bytes.Equal(dec.UnwrapHybridPub.Bytes(), c1.UnwrapHybridPub.Bytes()) {
		t.Fatal("decoded hybrid fields differ")
	}
	id := dec.Identity()
	if !id.IsHybrid() || !id.MLDSA.Equal(c1.IdentityMLDSAPub) || !id.Ed25519.Equal(c1.IdentityPub) {
		t.Fatal("Identity")
	}
	// Field layout: 7 and 8 are signed with the record; 6 is the hybrid
	// signature over the record without field 6 under user-gen.
	r, err := rec.Decode(GenerationCertSchema, enc)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Bytes(7)) != 1216 || len(r.Bytes(8)) != 1952 || len(r.Bytes(6)) != 3373 || len(r.Bytes(3)) != 32 {
		t.Fatal("field lengths")
	}
	tbs, _ := c1.toRecord(false).Encode()
	if !bytes.Contains(tbs, r.Bytes(7)) || !bytes.Contains(tbs, r.Bytes(8)) {
		t.Fatal("fields 7 and 8 must be signed")
	}
	if !VerifyHybrid(root.Public(), DomainUserGen, tbs, c1.Signature) {
		t.Fatal("signature is not the hybrid signature over the unsigned record")
	}
	if err := VerifyGenerationChainBy(rs, []*GenerationCert{c1, c2, hybridGenCert(t, u, root, 3)}); err != nil {
		t.Fatal(err)
	}
	// An Ed25519 chain verifies with VerifyGenerationChainBy and an
	// Ed25519 root as with VerifyGenerationChain.
	eu, eroot := testUser(t, 22)
	ec := []*GenerationCert{genCert(t, eu, eroot, 1), genCert(t, eu, eroot, 2)}
	if err := VerifyGenerationChainBy(SignerKey{Ed25519: eroot.Public().(ed25519.PublicKey)}, ec); err != nil {
		t.Fatal(err)
	}
	if ec[0].IsHybrid() || ec[0].Identity().IsHybrid() {
		t.Fatal("Ed25519 generation reported as hybrid")
	}
}

// TestHybridGenerationCertForm: the form follows from the root key that
// the caller passes, never from the signature length. Every mismatch is
// ErrForm; the old functions reject every hybrid certificate.
func TestHybridGenerationCertForm(t *testing.T) {
	u, root := hybridUser(t, 23)
	hc := hybridGenCert(t, u, root, 1)
	// An Ed25519 generation signed by the Ed25519 part of the same root.
	ec := genCert(t, u, root.Ed25519, 1)
	hybridRoot := signerOf(root)
	edRoot := edSigner(root)

	if err := ec.VerifyBy(edRoot); err != nil {
		t.Fatal(err)
	}
	if err := ec.VerifyBy(hybridRoot); !errors.Is(err, ErrForm) {
		t.Fatalf("Ed25519 generation under a hybrid root: %v", err)
	}
	if err := hc.VerifyBy(edRoot); !errors.Is(err, ErrForm) {
		t.Fatalf("hybrid generation under an Ed25519 root: %v", err)
	}
	// The old functions reject the hybrid record explicitly instead of
	// checking only its Ed25519 part.
	if err := hc.Verify(root.Ed25519.Public().(ed25519.PublicKey)); !errors.Is(err, ErrForm) {
		t.Fatalf("Verify of a hybrid generation: %v", err)
	}
	if err := VerifyGenerationChain(root.Ed25519.Public().(ed25519.PublicKey), []*GenerationCert{hc}); !errors.Is(err, ErrForm) {
		t.Fatalf("VerifyGenerationChain with a hybrid generation: %v", err)
	}
	if err := VerifyGenerationChainBy(hybridRoot, []*GenerationCert{hc, genCert(t, u, root.Ed25519, 2)}); !errors.Is(err, ErrForm) {
		t.Fatalf("mixed chain: %v", err)
	}
	// A hybrid generation whose signature is replaced by an Ed25519
	// signature of the old form (and the reverse) is not encodable and
	// fails VerifyBy with ErrForm before any signature check.
	tbs, _ := hc.toRecord(false).Encode()
	oldSig, _ := Sign(root.Ed25519, DomainUserGen, tbs)
	bad := *hc
	bad.Signature = oldSig
	if _, err := bad.Encode(); !errors.Is(err, ErrCert) {
		t.Fatalf("hybrid generation with Ed25519 signature encoded: %v", err)
	}
	if err := bad.VerifyBy(hybridRoot); !errors.Is(err, ErrForm) {
		t.Fatalf("hybrid generation with Ed25519 signature: %v", err)
	}
	b, _ := bad.toRecord(true).Encode()
	if _, err := DecodeGenerationCert(b); !errors.Is(err, ErrCert) {
		t.Fatalf("decoded hybrid generation with Ed25519 signature: %v", err)
	}
	etbs, _ := ec.toRecord(false).Encode()
	hsig, _ := SignHybrid(root, DomainUserGen, etbs)
	bad2 := *ec
	bad2.Signature = hsig
	if err := bad2.VerifyBy(hybridRoot); !errors.Is(err, ErrForm) {
		t.Fatalf("Ed25519 generation with hybrid signature: %v", err)
	}
	b2, _ := bad2.toRecord(true).Encode()
	if _, err := DecodeGenerationCert(b2); !errors.Is(err, ErrCert) {
		t.Fatalf("decoded Ed25519 generation with hybrid signature: %v", err)
	}
	// The Ed25519 part of the hybrid signature is no Ed25519 signature.
	bad3 := *hc
	bad3.Signature = hc.Signature[:64]
	if err := bad3.VerifyBy(hybridRoot); !errors.Is(err, ErrForm) {
		t.Fatalf("truncated hybrid signature: %v", err)
	}
	if Verify(root.Ed25519.Public().(ed25519.PublicKey), DomainUserGen, tbs, hc.Signature[:64]) {
		t.Fatal("Ed25519 part verifies as old signature")
	}
	// Tampering under the right form is a signature error.
	tampered := *hc
	tampered.Signature = append([]byte(nil), hc.Signature...)
	tampered.Signature[100] ^= 1
	if err := tampered.VerifyBy(hybridRoot); !errors.Is(err, ErrSignature) || errors.Is(err, ErrForm) {
		t.Fatalf("tampered ML-DSA part: %v", err)
	}
	_, other := hybridUser(t, 24)
	if err := hc.VerifyBy(signerOf(other)); !errors.Is(err, ErrSignature) {
		t.Fatalf("foreign root: %v", err)
	}
	mixed := SignerKey{Ed25519: root.Public().Ed25519, MLDSA: other.Public().MLDSA}
	if err := hc.VerifyBy(mixed); !errors.Is(err, ErrSignature) {
		t.Fatalf("foreign ML-DSA root: %v", err)
	}
	otherU, _ := hybridUser(t, 25)
	swapped := *hc
	ok := hybridGenCert(t, otherU, root, 1)
	swapped.IdentityMLDSAPub = ok.IdentityMLDSAPub
	if err := swapped.VerifyBy(hybridRoot); !errors.Is(err, ErrSignature) {
		t.Fatalf("field 8 not signed: %v", err)
	}
	swapped = *hc
	swapped.UnwrapHybridPub = ok.UnwrapHybridPub
	if err := swapped.VerifyBy(hybridRoot); !errors.Is(err, ErrSignature) {
		t.Fatalf("field 7 not signed: %v", err)
	}
}

// hybridGenRaw encodes a user-gen record from raw field values, as a
// forger with a hand-written encoder would; it uses a schema of the same
// type with variable lengths so that wrong lengths can be written.
func hybridGenRaw(t *testing.T, f map[uint8][]byte, gen uint32) []byte {
	t.Helper()
	loose := rec.MustSchema("gomail/v1/rec/user-gen",
		rec.Field{Num: 1, Name: "gen", Kind: rec.U32, Required: true},
		rec.Field{Num: 2, Name: "identity_pub", Kind: rec.Bytes, MaxLen: 4096},
		rec.Field{Num: 3, Name: "unwrap_pub", Kind: rec.Bytes, MaxLen: 4096},
		rec.Field{Num: 4, Name: "created", Kind: rec.I64, Required: true},
		rec.Field{Num: 5, Name: "revokes", Kind: rec.U32},
		rec.Field{Num: 6, Name: "sig", Kind: rec.Bytes, MaxLen: 8192},
		rec.Field{Num: 7, Name: "unwrap_hybrid_pub", Kind: rec.Bytes, MaxLen: 4096},
		rec.Field{Num: 8, Name: "identity_mldsa_pub", Kind: rec.Bytes, MaxLen: 4096},
	)
	r := rec.New(loose).SetU32(1, gen).SetI64(4, 1)
	for n := uint8(2); n <= 8; n++ {
		if n == 4 || n == 5 {
			continue
		}
		if v, ok := f[n]; ok {
			r.SetBytes(n, v)
		}
	}
	b, err := r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestDecodeHybridGenerationCertRejects: fields 7 and 8 come only
// together, have exact lengths and valid encodings, and fix the length
// of the signature.
func TestDecodeHybridGenerationCertRejects(t *testing.T) {
	u, root := hybridUser(t, 26)
	c := hybridGenCert(t, u, root, 1)
	base := map[uint8][]byte{
		2: c.IdentityPub, 3: c.UnwrapPub.Bytes(), 6: c.Signature,
		7: c.UnwrapHybridPub.Bytes(), 8: c.IdentityMLDSAPub.Bytes(),
	}
	with := func(n uint8, v []byte) map[uint8][]byte {
		m := map[uint8][]byte{}
		for k, x := range base {
			m[k] = x
		}
		if v == nil {
			delete(m, n)
		} else {
			m[n] = v
		}
		return m
	}
	if _, err := DecodeGenerationCert(hybridGenRaw(t, base, 1)); err != nil {
		t.Fatalf("sanity: %v", err)
	}
	badKEM := append([]byte(nil), c.UnwrapHybridPub.Bytes()...)
	for i := 0; i < 2; i++ { // an ML-KEM coefficient >= q
		badKEM[i] = 0xff
	}
	cases := map[string]map[uint8][]byte{
		"field 7 without 8":     with(8, nil),
		"field 8 without 7":     with(7, nil),
		"field 7 short":         with(7, base[7][:1215]),
		"field 7 long":          with(7, append(bytes.Clone(base[7]), 0)),
		"field 8 short":         with(8, base[8][:1951]),
		"field 8 long":          with(8, append(bytes.Clone(base[8]), 0)),
		"field 7 empty":         with(7, []byte{}),
		"field 7 invalid":       with(7, badKEM),
		"signature 64":          with(6, c.Signature[:64]),
		"signature 3372":        with(6, c.Signature[:3372]),
		"signature 3374":        with(6, append(bytes.Clone(c.Signature), 0)),
		"signature 65":          with(6, c.Signature[:65]),
		"signature empty":       with(6, []byte{}),
		"signature missing":     with(6, nil),
		"field 3 missing":       with(3, nil),
		"field 3 is the hybrid": with(3, base[7]),
		"identity 33":           with(2, append(bytes.Clone(c.IdentityPub), 0)),
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := DecodeGenerationCert(hybridGenRaw(t, f, 1))
			if err == nil || got != nil {
				t.Fatal("accepted")
			}
			if !errors.Is(err, ErrCert) {
				t.Fatalf("error %v", err)
			}
		})
	}
	// An Ed25519 generation with a hybrid-length signature or with only
	// one of the hybrid fields is rejected too.
	e := genCert(t, u, root.Ed25519, 1)
	eb := map[uint8][]byte{2: e.IdentityPub, 3: e.UnwrapPub.Bytes(), 6: c.Signature}
	if _, err := DecodeGenerationCert(hybridGenRaw(t, eb, 1)); !errors.Is(err, ErrCert) {
		t.Fatalf("Ed25519 generation with 3373-byte signature: %v", err)
	}
	for n := uint8(7); n <= 8; n++ {
		one := map[uint8][]byte{2: e.IdentityPub, 3: e.UnwrapPub.Bytes(), 6: e.Signature, n: base[n]}
		if got, err := DecodeGenerationCert(hybridGenRaw(t, one, 1)); !errors.Is(err, ErrCert) || got != nil {
			t.Fatalf("Ed25519 generation with field %d alone: %v", n, err)
		}
	}
	// Structural checks of the constructor.
	id, _ := u.HybridIdentityKey(1)
	uw, _ := u.UnwrapKey(1)
	uh, _ := u.UnwrapKeyHybrid(1)
	x25519KEM, _ := hpke.DHKEM(uw.Curve()).NewPublicKey(uw.PublicKey().Bytes())
	for name, f := range map[string]func() (*GenerationCert, error){
		"no ML-DSA identity": func() (*GenerationCert, error) {
			return NewHybridGenerationCert(root, 1, &HybridPublicKey{Ed25519: id.Public().Ed25519}, uw.PublicKey(), uh.PublicKey(), 1)
		},
		"no hybrid unwrap key": func() (*GenerationCert, error) {
			return NewHybridGenerationCert(root, 1, id.Public(), uw.PublicKey(), nil, 1)
		},
		"X25519 KEM as hybrid unwrap key": func() (*GenerationCert, error) {
			return NewHybridGenerationCert(root, 1, id.Public(), uw.PublicKey(), x25519KEM, 1)
		},
		"zero ML-DSA identity": func() (*GenerationCert, error) {
			return NewHybridGenerationCert(root, 1, &HybridPublicKey{Ed25519: id.Public().Ed25519, MLDSA: &mldsa.PublicKey{}}, uw.PublicKey(), uh.PublicKey(), 1)
		},
		"no X25519 unwrap key": func() (*GenerationCert, error) {
			return NewHybridGenerationCert(root, 1, id.Public(), nil, uh.PublicKey(), 1)
		},
		"Ed25519 root only": func() (*GenerationCert, error) {
			return NewHybridGenerationCert(&HybridPrivateKey{Ed25519: root.Ed25519}, 1, id.Public(), uw.PublicKey(), uh.PublicKey(), 1)
		},
		"generation 0": func() (*GenerationCert, error) {
			return NewHybridGenerationCert(root, 0, id.Public(), uw.PublicKey(), uh.PublicKey(), 1)
		},
	} {
		if c, err := f(); err == nil || c != nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	// A record with only one of the two fields set in the struct is
	// neither encoded nor verified.
	half := *c
	half.IdentityMLDSAPub = nil
	if _, err := half.Encode(); !errors.Is(err, ErrCert) {
		t.Fatal("half hybrid encoded")
	}
	if err := half.VerifyBy(signerOf(root)); !errors.Is(err, ErrCert) {
		t.Fatal("half hybrid verified")
	}
	if half.IsHybrid() {
		t.Fatal("half hybrid reported as hybrid")
	}
}

// TestHybridPlatformCert: round trip, size and form rules of
// platform-cert (2.3, 3.8).
func TestHybridPlatformCert(t *testing.T) {
	var seed Seed
	seed[0] = 31
	p := DerivePlatform(&seed)
	idk, _ := p.HybridIdentityKey(1)
	ing, _ := p.HybridIngestKey(1)
	adm, _ := p.HybridAdminKey(2)
	ids := signerOf(idk)
	c, err := NewHybridPlatformCert(idk, 1, RoleIngest, 1, ing.Public(), 1_761_400_000_000)
	if err != nil {
		t.Fatal(err)
	}
	if !c.IsHybrid() || !c.Key().IsHybrid() || !c.Key().MLDSA.Equal(ing.Public().MLDSA) {
		t.Fatal("hybrid certificate")
	}
	if err := c.VerifyBy(ids); err != nil {
		t.Fatal(err)
	}
	enc, _ := c.Encode()
	if len(enc) != 5437 {
		t.Fatalf("size %d, want 5437", len(enc))
	}
	dec, err := DecodePlatformCert(enc)
	if err != nil {
		t.Fatal(err)
	}
	if re, _ := dec.Encode(); !bytes.Equal(re, enc) {
		t.Fatal("re-encoding differs")
	}
	if err := dec.VerifyBy(ids); err != nil {
		t.Fatal(err)
	}
	r, _ := rec.Decode(PlatformCertSchema, enc)
	if len(r.Bytes(7)) != 1952 || len(r.Bytes(6)) != 3373 {
		t.Fatal("field layout")
	}
	a, err := NewHybridPlatformCert(idk, 1, RoleAdmin, 2, adm.Public(), 5)
	if err != nil || a.VerifyBy(ids) != nil {
		t.Fatalf("admin: %v", err)
	}
	// Forms.
	edID := edSigner(idk)
	if err := c.VerifyBy(edID); !errors.Is(err, ErrForm) {
		t.Fatalf("hybrid certificate under an Ed25519 identity: %v", err)
	}
	if err := c.Verify(edID.Ed25519); !errors.Is(err, ErrForm) {
		t.Fatalf("Verify of a hybrid certificate: %v", err)
	}
	ec, _ := NewPlatformCert(idk.Ed25519, 1, RoleIngest, 1, ing.Ed25519.Public().(ed25519.PublicKey), 1)
	if err := ec.VerifyBy(edID); err != nil {
		t.Fatal(err)
	}
	if err := ec.VerifyBy(ids); !errors.Is(err, ErrForm) {
		t.Fatalf("Ed25519 certificate under a hybrid identity: %v", err)
	}
	if ec.IsHybrid() || ec.Key().IsHybrid() {
		t.Fatal("Ed25519 certificate reported as hybrid")
	}
	// A hybrid identity certifies only hybrid keys.
	if x, err := NewHybridPlatformCert(idk, 1, RoleIngest, 1, &HybridPublicKey{Ed25519: ing.Public().Ed25519}, 1); err == nil || x != nil {
		t.Fatal("hybrid identity certified an Ed25519 key")
	}
	// Signature of the other form, field 7 and lengths.
	tbs, _ := c.toRecord(false).Encode()
	old, _ := Sign(idk.Ed25519, DomainPlatformCert, tbs)
	bad := *c
	bad.Signature = old
	if err := bad.VerifyBy(ids); !errors.Is(err, ErrForm) {
		t.Fatalf("old signature under a hybrid identity: %v", err)
	}
	if _, err := bad.Encode(); !errors.Is(err, ErrCert) {
		t.Fatal("hybrid certificate with an Ed25519 signature encoded")
	}
	b, _ := bad.toRecord(true).Encode()
	if _, err := DecodePlatformCert(b); !errors.Is(err, ErrCert) {
		t.Fatal("hybrid certificate with an Ed25519 signature decoded")
	}
	etbs, _ := ec.toRecord(false).Encode()
	hs, _ := SignHybrid(idk, DomainPlatformCert, etbs)
	bad2 := *ec
	bad2.Signature = hs
	if err := bad2.VerifyBy(ids); !errors.Is(err, ErrForm) {
		t.Fatalf("Ed25519 certificate with hybrid signature: %v", err)
	}
	b2, _ := bad2.toRecord(true).Encode()
	if _, err := DecodePlatformCert(b2); !errors.Is(err, ErrCert) {
		t.Fatal("Ed25519 certificate with a hybrid signature decoded")
	}
	swapped := *c
	swapped.PubMLDSA = adm.Public().MLDSA
	if err := swapped.VerifyBy(ids); !errors.Is(err, ErrSignature) {
		t.Fatalf("field 7 not signed: %v", err)
	}
	loose := rec.MustSchema("gomail/v1/rec/platform-cert",
		rec.Field{Num: 1, Name: "role", Kind: rec.U8, Required: true},
		rec.Field{Num: 2, Name: "gen", Kind: rec.U32, Required: true},
		rec.Field{Num: 3, Name: "pub", Kind: rec.Bytes, Size: 32, Required: true},
		rec.Field{Num: 4, Name: "identity_gen", Kind: rec.U32, Required: true},
		rec.Field{Num: 5, Name: "valid_from", Kind: rec.I64, Required: true},
		rec.Field{Num: 6, Name: "sig", Kind: rec.Bytes, MaxLen: 8192},
		rec.Field{Num: 7, Name: "pub_mldsa", Kind: rec.Bytes, MaxLen: 4096})
	raw := func(sig, ml []byte) []byte {
		r := rec.New(loose).SetU8(1, 2).SetU32(2, 1).SetBytes(3, c.Pub).SetU32(4, 1).SetI64(5, c.ValidFrom).SetBytes(6, sig)
		if ml != nil {
			r.SetBytes(7, ml)
		}
		b, err := r.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if _, err := DecodePlatformCert(raw(c.Signature, c.PubMLDSA.Bytes())); err != nil {
		t.Fatalf("sanity: %v", err)
	}
	for name, b := range map[string][]byte{
		"field 7 short":  raw(c.Signature, c.PubMLDSA.Bytes()[:1951]),
		"field 7 long":   raw(c.Signature, append(c.PubMLDSA.Bytes(), 0)),
		"field 7 empty":  raw(c.Signature, []byte{}),
		"signature 3372": raw(c.Signature[:3372], c.PubMLDSA.Bytes()),
		"signature 64":   raw(c.Signature[:64], c.PubMLDSA.Bytes()),
		"no field 7":     raw(c.Signature, nil),
	} {
		if got, err := DecodePlatformCert(b); err == nil || got != nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

// TestHybridPlatformSuccession: round trip, size and form rules of
// platform-succ.
func TestHybridPlatformSuccession(t *testing.T) {
	var seed Seed
	seed[0] = 32
	p := DerivePlatform(&seed)
	g1, _ := p.HybridIdentityKey(1)
	g2, _ := p.HybridIdentityKey(2)
	s, err := NewHybridPlatformSuccession(g1, 2, g2.Public(), 7)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyBy(signerOf(g1), 1); err != nil {
		t.Fatal(err)
	}
	enc, _ := s.Encode()
	if len(enc) != 5422 {
		t.Fatalf("size %d, want 5422", len(enc))
	}
	dec, err := DecodePlatformSuccession(enc)
	if err != nil {
		t.Fatal(err)
	}
	if re, _ := dec.Encode(); !bytes.Equal(re, enc) {
		t.Fatal("re-encoding differs")
	}
	if err := dec.VerifyBy(signerOf(g1), 1); err != nil {
		t.Fatal(err)
	}
	if !dec.IsHybrid() || !dec.Key().MLDSA.Equal(g2.Public().MLDSA) {
		t.Fatal("successor key")
	}
	r, _ := rec.Decode(PlatformSuccessionSchema, enc)
	if len(r.Bytes(5)) != 1952 || len(r.Bytes(4)) != 3373 {
		t.Fatal("field layout")
	}
	if err := s.VerifyBy(signerOf(g1), 2); !errors.Is(err, ErrGeneration) {
		t.Fatal("generation must follow")
	}
	if err := s.VerifyBy(signerOf(g2), 1); !errors.Is(err, ErrSignature) {
		t.Fatal("wrong predecessor")
	}
	if err := s.VerifyBy(edSigner(g1), 1); !errors.Is(err, ErrForm) {
		t.Fatalf("hybrid succession under an Ed25519 identity: %v", err)
	}
	if err := s.Verify(edSigner(g1).Ed25519, 1); !errors.Is(err, ErrForm) {
		t.Fatalf("Verify of a hybrid succession: %v", err)
	}
	es, _ := NewPlatformSuccession(g1.Ed25519, 2, g2.Public().Ed25519, 7)
	if err := es.VerifyBy(edSigner(g1), 1); err != nil {
		t.Fatal(err)
	}
	if err := es.VerifyBy(signerOf(g1), 1); !errors.Is(err, ErrForm) {
		t.Fatalf("Ed25519 succession under a hybrid identity: %v", err)
	}
	if x, err := NewHybridPlatformSuccession(g1, 2, &HybridPublicKey{Ed25519: g2.Public().Ed25519}, 1); err == nil || x != nil {
		t.Fatal("hybrid identity named an Ed25519 successor")
	}
	if x, err := NewHybridPlatformSuccession(g1, 1, g2.Public(), 1); !errors.Is(err, ErrGeneration) || x != nil {
		t.Fatal("successor generation 1")
	}
	tbs, _ := s.toRecord(false).Encode()
	old, _ := Sign(g1.Ed25519, DomainPlatformSuccession, tbs)
	bad := *s
	bad.Signature = old
	if err := bad.VerifyBy(signerOf(g1), 1); !errors.Is(err, ErrForm) {
		t.Fatalf("old signature under a hybrid identity: %v", err)
	}
	b, _ := bad.toRecord(true).Encode()
	if _, err := DecodePlatformSuccession(b); !errors.Is(err, ErrCert) {
		t.Fatal("hybrid succession with an Ed25519 signature decoded")
	}
	swapped := *s
	g3, _ := p.HybridIdentityKey(3)
	swapped.PubMLDSA = g3.Public().MLDSA
	if err := swapped.VerifyBy(signerOf(g1), 1); !errors.Is(err, ErrSignature) {
		t.Fatalf("field 5 not signed: %v", err)
	}
	var nilS *PlatformSuccession
	var nilC *PlatformCert
	var nilG *GenerationCert
	if nilS.VerifyBy(signerOf(g1), 1) == nil || nilC.VerifyBy(signerOf(g1)) == nil || nilG.VerifyBy(signerOf(g1)) == nil {
		t.Fatal("nil records verified")
	}
	if nilS.IsHybrid() || nilC.IsHybrid() || nilG.IsHybrid() {
		t.Fatal("nil records hybrid")
	}
	if err := VerifyGenerationChainBy(signerOf(g1), nil); !errors.Is(err, ErrGeneration) {
		t.Fatal("empty chain")
	}
	if err := VerifyGenerationChainBy(signerOf(g1), []*GenerationCert{nil}); !errors.Is(err, ErrCert) {
		t.Fatal("nil in chain")
	}
}

// TestHybridSchemasKeepPhase0Encoding: the schema changes of 3.8 leave
// the encoding of Ed25519 records byte-identical; the phase 0 vectors
// are checked by TestCertVectors, this checks the schemas themselves.
func TestHybridSchemasKeepPhase0Encoding(t *testing.T) {
	for _, tc := range []struct {
		s        *rec.Schema
		sig, new []uint8
	}{
		{GenerationCertSchema, []uint8{6}, []uint8{7, 8}},
		{PlatformCertSchema, []uint8{6}, []uint8{7}},
		{PlatformSuccessionSchema, []uint8{4}, []uint8{5}},
		{KeystoreContentSchema, nil, []uint8{4, 5}},
	} {
		for _, f := range tc.s.Fields {
			for _, n := range tc.new {
				if f.Num == n && f.Required {
					t.Fatalf("%s field %d must be optional", tc.s.Type, n)
				}
			}
			for _, n := range tc.sig {
				if f.Num == n && (f.Size != 0 || f.MaxLen != HybridSignatureSize || f.Required) {
					t.Fatalf("%s signature field %d", tc.s.Type, n)
				}
			}
		}
	}
}

// TestVerifyGenerationChainByPositions: VerifyGenerationChainBy accepts
// only the complete, contiguous generations 1..n in order (as
// VerifyGenerationChain does), in both forms of the root. Every
// certificate below verifies on its own, so only the position check of
// the chain rejects these chains (review 57, N1).
func TestVerifyGenerationChainByPositions(t *testing.T) {
	u, root := hybridUser(t, 24)
	h1, h2, h3 := hybridGenCert(t, u, root, 1), hybridGenCert(t, u, root, 2), hybridGenCert(t, u, root, 3)
	eu, eroot := testUser(t, 25)
	e1, e2, e3 := genCert(t, eu, eroot, 1), genCert(t, eu, eroot, 2), genCert(t, eu, eroot, 3)
	forms := []struct {
		name       string
		root       SignerKey
		g1, g2, g3 *GenerationCert
	}{
		{"hybrid", signerOf(root), h1, h2, h3},
		{"Ed25519", SignerKey{Ed25519: eroot.Public().(ed25519.PublicKey)}, e1, e2, e3},
	}
	for _, f := range forms {
		for _, c := range []*GenerationCert{f.g1, f.g2, f.g3} {
			if err := c.VerifyBy(f.root); err != nil {
				t.Fatalf("%s generation %d alone: %v", f.name, c.Gen, err)
			}
		}
		if err := VerifyGenerationChainBy(f.root, []*GenerationCert{f.g1, f.g2, f.g3}); err != nil {
			t.Fatalf("%s chain 1..3: %v", f.name, err)
		}
		chains := []struct {
			name  string
			chain []*GenerationCert
		}{
			{"empty", []*GenerationCert{}},
			{"duplicate [g1,g1]", []*GenerationCert{f.g1, f.g1}},
			{"gap [g1,g3]", []*GenerationCert{f.g1, f.g3}},
			{"descending [g2,g1]", []*GenerationCert{f.g2, f.g1}},
			{"starts at 2 [g2,g3]", []*GenerationCert{f.g2, f.g3}},
			{"duplicate at the end [g1,g2,g2]", []*GenerationCert{f.g1, f.g2, f.g2}},
		}
		for _, c := range chains {
			err := VerifyGenerationChainBy(f.root, c.chain)
			if !errors.Is(err, ErrGeneration) || errors.Is(err, ErrSignature) || errors.Is(err, ErrForm) {
				t.Errorf("%s chain %s: %v, want ErrGeneration", f.name, c.name, err)
			}
			// The old function agrees for the Ed25519 form.
			if f.name == "Ed25519" {
				if err := VerifyGenerationChain(eroot.Public().(ed25519.PublicKey), c.chain); !errors.Is(err, ErrGeneration) {
					t.Errorf("VerifyGenerationChain %s: %v, want ErrGeneration", c.name, err)
				}
			}
		}
	}
}

// TestCheckFormMessage: the form error names the signer with the right
// article.
func TestCheckFormMessage(t *testing.T) {
	u, root := hybridUser(t, 26)
	hc := hybridGenCert(t, u, root, 1)
	ec := genCert(t, u, root.Ed25519, 1)
	err := ec.VerifyBy(signerOf(root))
	if !errors.Is(err, ErrForm) || !strings.Contains(err.Error(), "Ed25519 generation certificate under a hybrid signer") {
		t.Fatalf("Ed25519 record under a hybrid signer: %v", err)
	}
	err = hc.VerifyBy(edSigner(root))
	if !errors.Is(err, ErrForm) || !strings.Contains(err.Error(), "hybrid generation certificate under an Ed25519 signer") {
		t.Fatalf("hybrid record under an Ed25519 signer: %v", err)
	}
}
