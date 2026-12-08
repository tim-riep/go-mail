package keys

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

// Fuzz targets for the records and the key store of version 1.5. Each
// accepted input must re-encode byte-identically, its signature length
// must follow from its own fields, and verification against fixed signer
// keys of both forms must never panic and must accept at most the form
// that the record has.

type fuzzKeys struct {
	user     *UserRoot
	root     *HybridPrivateKey
	identity *HybridPrivateKey // platform identity generation 1
}

func newFuzzKeys(f *testing.F) fuzzKeys {
	f.Helper()
	var seed Seed
	seed[2] = 2
	u := DeriveUser(&seed)
	root, err := u.HybridRootKey()
	if err != nil {
		f.Fatal(err)
	}
	id, err := DerivePlatform(&seed).HybridIdentityKey(1)
	if err != nil {
		f.Fatal(err)
	}
	return fuzzKeys{user: u, root: root, identity: id}
}

func (k fuzzKeys) signers() (hybrid, plain SignerKey, rootHybrid, rootPlain SignerKey) {
	ip := k.identity.Public()
	rp := k.root.Public()
	return SignerKey{Ed25519: ip.Ed25519, MLDSA: ip.MLDSA}, SignerKey{Ed25519: ip.Ed25519},
		SignerKey{Ed25519: rp.Ed25519, MLDSA: rp.MLDSA}, SignerKey{Ed25519: rp.Ed25519}
}

func FuzzDecodeHybridGenerationCert(f *testing.F) {
	k := newFuzzKeys(f)
	for g := uint32(1); g <= 2; g++ {
		id, _ := k.user.HybridIdentityKey(g)
		uw, _ := k.user.UnwrapKey(g)
		uh, _ := k.user.UnwrapKeyHybrid(g)
		c, err := NewHybridGenerationCert(k.root, g, id.Public(), uw.PublicKey(), uh.PublicKey(), 1)
		if err != nil {
			f.Fatal(err)
		}
		enc, _ := c.Encode()
		f.Add(enc)
		e, _ := NewGenerationCert(k.root.Ed25519, g, id.Ed25519.Public().(ed25519.PublicKey), uw.PublicKey(), 1)
		eenc, _ := e.Encode()
		f.Add(eenc)
	}
	_, _, rh, rp := k.signers()
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := DecodeGenerationCert(data)
		if err != nil {
			if c != nil {
				t.Fatal("certificate returned with error")
			}
			return
		}
		enc, err := c.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(enc, data) {
			t.Fatal("accepted certificate does not re-encode identically")
		}
		if (c.UnwrapHybridPub == nil) != (c.IdentityMLDSAPub == nil) {
			t.Fatal("accepted half a hybrid generation")
		}
		if want := map[bool]int{true: HybridSignatureSize, false: ed25519.SignatureSize}[c.IsHybrid()]; len(c.Signature) != want {
			t.Fatal("signature length does not follow from fields 7 and 8")
		}
		okH := c.VerifyBy(rh) == nil
		okP := c.VerifyBy(rp) == nil
		if (okH && !c.IsHybrid()) || (okP && c.IsHybrid()) {
			t.Fatal("verified in the wrong form")
		}
		if c.IsHybrid() && c.Verify(rp.Ed25519) == nil {
			t.Fatal("the Ed25519 check accepted a hybrid certificate")
		}
	})
}

func FuzzDecodeHybridPlatformCert(f *testing.F) {
	k := newFuzzKeys(f)
	var seed Seed
	seed[2] = 2
	p := DerivePlatform(&seed)
	ing, _ := p.HybridIngestKey(1)
	c, err := NewHybridPlatformCert(k.identity, 1, RoleIngest, 1, ing.Public(), 1)
	if err != nil {
		f.Fatal(err)
	}
	enc, _ := c.Encode()
	f.Add(enc)
	e, _ := NewPlatformCert(k.identity.Ed25519, 1, RoleAdmin, 2, ing.Ed25519.Public().(ed25519.PublicKey), 1)
	eenc, _ := e.Encode()
	f.Add(eenc)
	ih, ip, _, _ := k.signers()
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := DecodePlatformCert(data)
		if err != nil {
			if c != nil {
				t.Fatal("certificate returned with error")
			}
			return
		}
		enc, err := c.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(enc, data) {
			t.Fatal("accepted certificate does not re-encode identically")
		}
		if want := map[bool]int{true: HybridSignatureSize, false: ed25519.SignatureSize}[c.IsHybrid()]; len(c.Signature) != want {
			t.Fatal("signature length does not follow from field 7")
		}
		okH := c.VerifyBy(ih) == nil
		okP := c.VerifyBy(ip) == nil
		if (okH && !c.IsHybrid()) || (okP && c.IsHybrid()) {
			t.Fatal("verified in the wrong form")
		}
		if c.IsHybrid() && c.Verify(ip.Ed25519) == nil {
			t.Fatal("the Ed25519 check accepted a hybrid certificate")
		}
	})
}

func FuzzDecodeHybridPlatformSuccession(f *testing.F) {
	k := newFuzzKeys(f)
	var seed Seed
	seed[2] = 2
	p := DerivePlatform(&seed)
	g2, _ := p.HybridIdentityKey(2)
	s, err := NewHybridPlatformSuccession(k.identity, 2, g2.Public(), 1)
	if err != nil {
		f.Fatal(err)
	}
	enc, _ := s.Encode()
	f.Add(enc)
	e, _ := NewPlatformSuccession(k.identity.Ed25519, 2, g2.Ed25519.Public().(ed25519.PublicKey), 1)
	eenc, _ := e.Encode()
	f.Add(eenc)
	ih, ip, _, _ := k.signers()
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := DecodePlatformSuccession(data)
		if err != nil {
			if s != nil {
				t.Fatal("succession returned with error")
			}
			return
		}
		enc, err := s.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(enc, data) {
			t.Fatal("accepted succession does not re-encode identically")
		}
		if want := map[bool]int{true: HybridSignatureSize, false: ed25519.SignatureSize}[s.IsHybrid()]; len(s.Signature) != want {
			t.Fatal("signature length does not follow from field 5")
		}
		okH := s.VerifyBy(ih, 1) == nil
		okP := s.VerifyBy(ip, 1) == nil
		if (okH && !s.IsHybrid()) || (okP && s.IsHybrid()) {
			t.Fatal("verified in the wrong form")
		}
		if s.IsHybrid() && s.Verify(ip.Ed25519, 1) == nil {
			t.Fatal("the Ed25519 check accepted a hybrid succession")
		}
	})
}

func FuzzOpenHybridKeystore(f *testing.F) {
	var seed Seed
	seed[1] = 1
	u := DeriveUser(&seed)
	id, _ := u.HybridIdentityKey(1)
	uw, _ := u.UnwrapKey(1)
	uh, _ := u.UnwrapKeyHybrid(1)
	k := &HybridKeystore{Generation: 1, Identity: id.Ed25519, Unwrap: uw, IdentityMLDSA: id.MLDSA, UnwrapHybrid: uh}
	pass := []byte("fuzz")
	data, err := k.seal(pass, bytes.NewReader(make([]byte, 64)), DefaultKDFParams, fastKDF)
	if err != nil {
		f.Fatal(err)
	}
	v1, err := (&Keystore{Generation: 1, Identity: id.Ed25519, Unwrap: uw}).seal(pass, bytes.NewReader(make([]byte, 64)), DefaultKDFParams, fastKDF)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Add(v1)
	f.Add(data[:8])
	uhSeed, _ := uh.Bytes()
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := openHybridKeystore(data, pass, fastKDF)
		v1, err1 := openKeystore(data, pass, fastKDF)
		if err1 == nil && err == nil {
			t.Fatal("both readers accepted the same file")
		}
		if err1 != nil && v1 != nil {
			t.Fatal("version 1 key store returned with error")
		}
		if err != nil {
			if got != nil {
				t.Fatal("key store returned with error")
			}
			return
		}
		// Only the untouched seed authenticates; anything accepted holds
		// exactly its keys and has a byte-identical header.
		s, err := got.UnwrapHybrid.Bytes()
		if err != nil || got.Generation != 1 || !bytes.Equal(got.Identity, id.Ed25519) || !bytes.Equal(got.Unwrap.Bytes(), uw.Bytes()) ||
			!got.IdentityMLDSA.Equal(id.MLDSA) || !bytes.Equal(s, uhSeed) {
			t.Fatal("accepted key store with different content")
		}
		hdr, _, err := parseKeystore(data)
		if err != nil || hdr.U8(1) != KeystoreVersionHybrid {
			t.Fatal("accepted key store is not version 2")
		}
		hb, _ := hdr.Encode()
		if !bytes.Equal(hb, data[8:8+len(hb)]) {
			t.Fatal("header does not re-encode identically")
		}
	})
}
