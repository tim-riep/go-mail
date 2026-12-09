package keys

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"errors"
	"testing"

	"github.com/tim-riep/go-mail/internal/rec"
)

func testHybridKeystore(t *testing.T) *HybridKeystore {
	t.Helper()
	var seed Seed
	seed[0] = 43
	u := DeriveUser(&seed)
	id, err := u.HybridIdentityKey(3)
	if err != nil {
		t.Fatal(err)
	}
	uw, _ := u.UnwrapKey(3)
	uh, err := u.UnwrapKeyHybrid(3)
	if err != nil {
		t.Fatal(err)
	}
	return &HybridKeystore{Generation: 3, Identity: id.Ed25519, Unwrap: uw, IdentityMLDSA: id.MLDSA, UnwrapHybrid: uh}
}

func fixedRandom() *bytes.Reader { return bytes.NewReader(bytes.Repeat([]byte{0x5a}, 64)) }

func sameHybridKeys(t *testing.T, got, want *HybridKeystore) {
	t.Helper()
	gs, _ := got.UnwrapHybrid.Bytes()
	ws, _ := want.UnwrapHybrid.Bytes()
	if got.Generation != want.Generation || !bytes.Equal(got.Identity, want.Identity) ||
		!bytes.Equal(got.Unwrap.Bytes(), want.Unwrap.Bytes()) || !got.IdentityMLDSA.Equal(want.IdentityMLDSA) ||
		!bytes.Equal(gs, ws) || !bytes.Equal(got.UnwrapHybrid.PublicKey().Bytes(), want.UnwrapHybrid.PublicKey().Bytes()) {
		t.Fatal("keys differ")
	}
}

func TestHybridKeystoreRoundTrip(t *testing.T) {
	k := testHybridKeystore(t)
	pass := []byte("pw")
	data, err := k.seal(pass, fixedRandom(), DefaultKDFParams, fastKDF)
	if err != nil {
		t.Fatal(err)
	}
	hdr, _, err := parseKeystore(data)
	if err != nil || hdr.U8(1) != KeystoreVersionHybrid || KeystoreVersionHybrid != 2 {
		t.Fatalf("header version: %v", err)
	}
	got, err := openHybridKeystore(data, pass, fastKDF)
	if err != nil {
		t.Fatal(err)
	}
	sameHybridKeys(t, got, k)
	if _, err := openHybridKeystore(data, []byte("wrong"), fastKDF); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	// The content is 188 bytes (PQ-ENTWURF 2.1): the version 1 content
	// plus fields 4 and 5.
	body, err := k.content()
	if err != nil {
		t.Fatal(err)
	}
	if len(body) != 188 {
		t.Fatalf("content %d bytes, want 188", len(body))
	}
	r, err := rec.Decode(KeystoreContentSchema, body)
	if err != nil || len(r.Bytes(4)) != 32 || len(r.Bytes(5)) != 32 || len(r.Bytes(3)) != 32 {
		t.Fatalf("content fields: %v", err)
	}
	// The hybrid identity key from the key store signs and verifies.
	hk := got.IdentityKey()
	sig, err := SignHybrid(hk, DomainCheckpoint, []byte("x"))
	if err != nil || !VerifyHybrid(k.IdentityKey().Public(), DomainCheckpoint, []byte("x"), sig) {
		t.Fatalf("identity key from the key store: %v", err)
	}
	got.Zero()
	if !bytes.Equal(got.Identity, make([]byte, ed25519.PrivateKeySize)) || got.Unwrap != nil || got.UnwrapHybrid != nil || got.IdentityMLDSA != nil {
		t.Fatal("Zero must clear the keys")
	}
	var nilKS *HybridKeystore
	nilKS.Zero()
	if nilKS.IdentityKey() != nil {
		t.Fatal("identity of a nil key store")
	}
}

func TestHybridKeystoreArgon2(t *testing.T) {
	k := testHybridKeystore(t)
	pass := []byte("correct horse battery staple")
	data, err := k.Seal(pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenHybridKeystore(data, pass)
	if err != nil {
		t.Fatal(err)
	}
	sameHybridKeys(t, got, k)
	// The old reader rejects version 2 with a clear error, before the KDF.
	if ks, err := OpenKeystore(data, pass); !errors.Is(err, ErrForm) || !errors.Is(err, ErrKeystore) || ks != nil {
		t.Fatalf("OpenKeystore on version 2: %v", err)
	}
}

// TestEncodeTwice is the mandatory test of PQ-ENTWURF 2.3 (rule 3) and
// D04 Nachtrag 56 for every place in keys that encodes private keys:
// encoding the same object twice gives the same bytes, and the key still
// fits its public part afterwards. Bytes of an hpke.PrivateKey returns the
// key's own seed; overwriting it instead of a copy would zero the seed.
func TestEncodeTwice(t *testing.T) {
	k := testHybridKeystore(t)
	seedBefore, _ := k.UnwrapHybrid.Bytes()
	seedBefore = bytes.Clone(seedBefore)
	pubBefore := k.UnwrapHybrid.PublicKey().Bytes()
	mlPub := k.IdentityMLDSA.PublicKey().Bytes()
	a, err := k.seal([]byte("pw"), fixedRandom(), DefaultKDFParams, fastKDF)
	if err != nil {
		t.Fatal(err)
	}
	b, err := k.seal([]byte("pw"), fixedRandom(), DefaultKDFParams, fastKDF)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("sealing twice with the same randomness gives different bytes")
	}
	c1, _ := k.content()
	c2, _ := k.content()
	if !bytes.Equal(c1, c2) {
		t.Fatal("encoding twice gives different bytes")
	}
	seedAfter, err := k.UnwrapHybrid.Bytes()
	if err != nil || !bytes.Equal(seedAfter, seedBefore) || bytes.Equal(seedAfter, make([]byte, 32)) {
		t.Fatal("encoding changed the seed of the hybrid unwrap key")
	}
	// The key still fits its public part: re-derived from its seed and
	// by a round trip of the KEM.
	re, err := hpke.MLKEM768X25519().NewPrivateKey(seedAfter)
	if err != nil || !bytes.Equal(re.PublicKey().Bytes(), pubBefore) || !bytes.Equal(k.UnwrapHybrid.PublicKey().Bytes(), pubBefore) {
		t.Fatal("hybrid unwrap key no longer fits its public key")
	}
	ct, err := hpke.Seal(k.UnwrapHybrid.PublicKey(), hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("info"), []byte("pt"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := hpke.Open(k.UnwrapHybrid, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("info"), ct); err != nil || string(pt) != "pt" {
		t.Fatalf("hybrid unwrap key no longer opens: %v", err)
	}
	if !bytes.Equal(k.IdentityMLDSA.PublicKey().Bytes(), mlPub) {
		t.Fatal("ML-DSA identity changed")
	}
	if !bytes.Equal(k.Identity.Public().(ed25519.PublicKey), ed25519.NewKeyFromSeed(k.Identity.Seed()).Public().(ed25519.PublicKey)) {
		t.Fatal("Ed25519 identity changed")
	}
	// The opened key store gives the same bytes again.
	got, err := openHybridKeystore(a, []byte("pw"), fastKDF)
	if err != nil {
		t.Fatal(err)
	}
	again, err := got.seal([]byte("pw"), fixedRandom(), DefaultKDFParams, fastKDF)
	if err != nil || !bytes.Equal(again, a) {
		t.Fatal("opened key store seals to other bytes")
	}
	// The same holds for the key store of version 1.
	v1 := testKeystore(t)
	x, _ := v1.seal([]byte("pw"), fixedRandom(), DefaultKDFParams, fastKDF)
	y, _ := v1.seal([]byte("pw"), fixedRandom(), DefaultKDFParams, fastKDF)
	if !bytes.Equal(x, y) || !bytes.Equal(v1.Unwrap.PublicKey().Bytes(), mustX25519Pub(t, v1.Unwrap.Bytes())) {
		t.Fatal("version 1 key store encodes differently the second time")
	}
}

func mustX25519Pub(t *testing.T, b []byte) []byte {
	t.Helper()
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes()
}

// TestKeystoreVersionContent: version 1 never has fields 4 and 5,
// version 2 always has both; each reader rejects the other version.
func TestKeystoreVersionContent(t *testing.T) {
	k := testHybridKeystore(t)
	pass := []byte("pw")
	idSeed := k.Identity.Seed()
	uw := k.Unwrap.Bytes()
	uh, _ := k.UnwrapHybrid.Bytes()
	ml := k.IdentityMLDSA.Bytes()
	content := func(f4, f5 []byte) []byte {
		r := rec.New(KeystoreContentSchema).SetU32(1, 3).SetBytes(2, idSeed).SetBytes(3, uw)
		if f4 != nil {
			r.SetBytes(4, f4)
		}
		if f5 != nil {
			r.SetBytes(5, f5)
		}
		b, err := r.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	seal := func(version uint8, body []byte) []byte {
		d, err := sealBodyVersion(version, body, pass, fixedRandom(), DefaultKDFParams, fastKDF)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	// Version 1 with a hybrid seed.
	for name, body := range map[string][]byte{
		"v1 with field 4":     content(uh, nil),
		"v1 with field 5":     content(nil, ml),
		"v1 with fields 4, 5": content(uh, ml),
	} {
		if ks, err := openKeystore(seal(1, body), pass, fastKDF); !errors.Is(err, ErrForm) || !errors.Is(err, ErrKeystore) || ks != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := openKeystore(seal(1, content(nil, nil)), pass, fastKDF); err != nil {
		t.Fatalf("sanity v1: %v", err)
	}
	// Version 2 without one of them.
	for name, body := range map[string][]byte{
		"v2 without field 4": content(nil, ml),
		"v2 without field 5": content(uh, nil),
		"v2 without both":    content(nil, nil),
	} {
		if ks, err := openHybridKeystore(seal(2, body), pass, fastKDF); !errors.Is(err, ErrForm) || !errors.Is(err, ErrKeystore) || ks != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := openHybridKeystore(seal(2, content(uh, ml)), pass, fastKDF); err != nil {
		t.Fatalf("sanity v2: %v", err)
	}
	// Each reader rejects the other version before the KDF runs.
	called := false
	spy := func(p, s []byte, kp KDFParams) []byte { called = true; return fastKDF(p, s, kp) }
	v2, _ := k.seal(pass, fixedRandom(), DefaultKDFParams, fastKDF)
	v1, _ := testKeystore(t).seal(pass, fixedRandom(), DefaultKDFParams, fastKDF)
	if ks, err := openKeystore(v2, pass, spy); !errors.Is(err, ErrForm) || !errors.Is(err, ErrKeystore) || ks != nil || called {
		t.Fatalf("old reader on version 2: %v (KDF ran: %v)", err, called)
	}
	if ks, err := openHybridKeystore(v1, pass, spy); !errors.Is(err, ErrForm) || !errors.Is(err, ErrKeystore) || ks != nil || called {
		t.Fatalf("new reader on version 1: %v (KDF ran: %v)", err, called)
	}
	for _, v := range []uint8{0, 3, 255} {
		d := rewriteHeader(t, v2, func(h *keystoreHeader) { h.version = v })
		if ks, err := openHybridKeystore(d, pass, spy); !errors.Is(err, ErrKeystore) || errors.Is(err, ErrForm) || ks != nil || called {
			t.Fatalf("version %d: %v", v, err)
		}
	}
	// The version is authenticated: a version 2 file relabelled as
	// version 1 (or the reverse) does not decrypt.
	if _, err := openKeystore(rewriteHeader(t, v2, func(h *keystoreHeader) { h.version = 1 }), pass, fastKDF); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("relabelled version 2: %v", err)
	}
	if _, err := openHybridKeystore(rewriteHeader(t, v1, func(h *keystoreHeader) { h.version = 2 }), pass, fastKDF); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("relabelled version 1: %v", err)
	}
	// Generation 0 and a malformed content are rejected in version 2 too.
	gen0, _ := rec.New(KeystoreContentSchema).SetU32(1, 0).SetBytes(2, idSeed).SetBytes(3, uw).SetBytes(4, uh).SetBytes(5, ml).Encode()
	if _, err := openHybridKeystore(seal(2, gen0), pass, fastKDF); !errors.Is(err, ErrGeneration) {
		t.Fatalf("generation 0: %v", err)
	}
	if _, err := openHybridKeystore(seal(2, append(content(uh, ml), 0)), pass, fastKDF); !errors.Is(err, ErrKeystore) {
		t.Fatalf("trailing byte: %v", err)
	}
	// Every single bit flip anywhere in a version 2 file is rejected.
	for i := range v2 {
		for bit := 0; bit < 8; bit++ {
			d := append([]byte(nil), v2...)
			d[i] ^= 1 << bit
			if got, err := openHybridKeystore(d, pass, fastKDF); err == nil || got != nil {
				t.Fatalf("bit %d of byte %d flipped: accepted", bit, i)
			}
		}
	}
}

// TestHybridKeystoreSealRejects: no key store of version 2 with a
// missing or malformed key.
func TestHybridKeystoreSealRejects(t *testing.T) {
	k := testHybridKeystore(t)
	x25519KEM, _ := hpke.DHKEM(ecdh.X25519()).NewPrivateKey(k.Unwrap.Bytes())
	noSeed, err := hpke.NewHybridPrivateKey(mustMLKEM(t), k.Unwrap)
	if err != nil {
		t.Fatal(err)
	}
	mut := func(f func(c *HybridKeystore)) *HybridKeystore {
		c := *k
		f(&c)
		return &c
	}
	for name, c := range map[string]*HybridKeystore{
		"nil":                     nil,
		"generation 0":            mut(func(c *HybridKeystore) { c.Generation = 0 }),
		"short identity":          mut(func(c *HybridKeystore) { c.Identity = c.Identity[:32] }),
		"no unwrap":               mut(func(c *HybridKeystore) { c.Unwrap = nil }),
		"no ML-DSA identity":      mut(func(c *HybridKeystore) { c.IdentityMLDSA = nil }),
		"zero ML-DSA identity":    mut(func(c *HybridKeystore) { c.IdentityMLDSA = &mldsa.PrivateKey{} }),
		"ML-DSA-44 identity":      mut(func(c *HybridKeystore) { c.IdentityMLDSA = mldsa44(t) }),
		"no hybrid unwrap":        mut(func(c *HybridKeystore) { c.UnwrapHybrid = nil }),
		"X25519 KEM as hybrid":    mut(func(c *HybridKeystore) { c.UnwrapHybrid = x25519KEM }),
		"hybrid key without seed": mut(func(c *HybridKeystore) { c.UnwrapHybrid = noSeed }),
	} {
		if b, err := c.seal([]byte("pw"), fixedRandom(), DefaultKDFParams, fastKDF); err == nil || b != nil {
			t.Fatalf("%s: sealed", name)
		}
	}
	if _, err := k.Seal(nil, nil); !errors.Is(err, ErrPassphrase) {
		t.Fatal("empty passphrase")
	}
	if _, err := k.seal([]byte("pw"), nil, KDFParams{MemoryKiB: 1, Passes: 1, Threads: 1}, fastKDF); !errors.Is(err, ErrKDFParams) {
		t.Fatal("weak parameters")
	}
}

func mustMLKEM(t *testing.T) *mlkem.DecapsulationKey768 {
	t.Helper()
	dk, err := mlkem.NewDecapsulationKey768(make([]byte, mlkem.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return dk
}

// TestZeroKeepsHybridSeed: HybridKeystore.Zero drops the hybrid unwrap
// key but never overwrites the slice returned by its Bytes method, which
// is the key's own seed (PLAN 2.2, PQ-ENTWURF 2.3, D04 Nachtrag). A caller
// that holds another reference to the same hpke.PrivateKey, such as the
// client with the derived key, keeps a working key with its seed after
// sealing the key store and zeroing it (review 57, N2). The same holds
// for a key store opened from its file.
func TestZeroKeepsHybridSeed(t *testing.T) {
	k := testHybridKeystore(t)
	data, err := k.seal([]byte("pw"), fixedRandom(), DefaultKDFParams, fastKDF)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := openHybridKeystore(data, []byte("pw"), fastKDF)
	if err != nil {
		t.Fatal(err)
	}
	for name, ks := range map[string]*HybridKeystore{"sealed": k, "opened": opened} {
		held := ks.UnwrapHybrid // another reference to the same key
		own, err := held.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		seed := bytes.Clone(own)
		pub := held.PublicKey().Bytes()
		ks.Zero()
		if ks.UnwrapHybrid != nil {
			t.Fatalf("%s: Zero must drop the hybrid unwrap key", name)
		}
		after, err := held.Bytes()
		if err != nil || !bytes.Equal(after, seed) || bytes.Equal(after, make([]byte, len(after))) {
			t.Fatalf("%s: Zero overwrote the seed of the hybrid unwrap key", name)
		}
		re, err := hpke.MLKEM768X25519().NewPrivateKey(after)
		if err != nil || !bytes.Equal(re.PublicKey().Bytes(), pub) {
			t.Fatalf("%s: seed no longer fits the public key", name)
		}
		ct, err := hpke.Seal(held.PublicKey(), hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("info"), []byte("pt"))
		if err != nil {
			t.Fatal(err)
		}
		if pt, err := hpke.Open(held, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("info"), ct); err != nil || string(pt) != "pt" {
			t.Fatalf("%s: held key no longer opens: %v", name, err)
		}
	}
}
