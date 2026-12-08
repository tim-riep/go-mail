package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"encoding/json"
	"os"
	"testing"
)

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
}

// TestDeriveHybridVectors: every label of version 1.5 for the three
// fixed seeds and generations 1 to 3, secret and public key.
func TestDeriveHybridVectors(t *testing.T) {
	var v struct {
		Seeds []struct {
			Name string `json:"name"`
			Seed string `json:"seed"`
			User struct {
				RootMLDSA     keyVector   `json:"root_mldsa65"`
				IdentityMLDSA []keyVector `json:"identity_mldsa65"`
				UnwrapHybrid  []keyVector `json:"unwrap_mlkem768x25519"`
			} `json:"user"`
			Platform struct {
				IdentityMLDSA []keyVector `json:"identity_mldsa65"`
				AdminMLDSA    []keyVector `json:"admin_mldsa65"`
				IngestMLDSA   []keyVector `json:"ingest_mldsa65"`
			} `json:"platform"`
		} `json:"seeds"`
	}
	readJSON(t, "testdata/derive_hybrid_vectors.json", &v)
	if len(v.Seeds) != 3 {
		t.Fatalf("%d seeds", len(v.Seeds))
	}
	checkML := func(what string, k *mldsa.PrivateKey, err error, kv keyVector) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if !bytes.Equal(k.Bytes(), unhex(t, kv.Secret)) || !bytes.Equal(k.PublicKey().Bytes(), unhex(t, kv.Public)) {
			t.Fatalf("%s differs from vector", what)
		}
		// The conversion alone reproduces the public key from the secret.
		re, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), unhex(t, kv.Secret))
		if err != nil || !bytes.Equal(re.PublicKey().Bytes(), unhex(t, kv.Public)) {
			t.Fatalf("%s: conversion of the secret", what)
		}
	}
	checkKEM := func(what string, k hpke.PrivateKey, err error, kv keyVector) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		seed, err := k.Bytes()
		if err != nil || !bytes.Equal(seed, unhex(t, kv.Secret)) || !bytes.Equal(k.PublicKey().Bytes(), unhex(t, kv.Public)) {
			t.Fatalf("%s differs from vector", what)
		}
		re, err := hpke.MLKEM768X25519().NewPrivateKey(unhex(t, kv.Secret))
		if err != nil || !bytes.Equal(re.PublicKey().Bytes(), unhex(t, kv.Public)) {
			t.Fatalf("%s: conversion of the secret", what)
		}
	}
	for _, sv := range v.Seeds {
		t.Run(sv.Name, func(t *testing.T) {
			var seed Seed
			copy(seed[:], unhex(t, sv.Seed))
			u := DeriveUser(&seed)
			p := DerivePlatform(&seed)
			k, err := u.RootKeyMLDSA()
			checkML("user root", k, err, sv.User.RootMLDSA)
			if sv.User.RootMLDSA.Gen != 0 {
				t.Fatal("the root has no generation")
			}
			lists := [][]keyVector{sv.User.IdentityMLDSA, sv.User.UnwrapHybrid, sv.Platform.IdentityMLDSA, sv.Platform.AdminMLDSA, sv.Platform.IngestMLDSA}
			for _, l := range lists {
				if len(l) != 3 {
					t.Fatalf("%d generations, want 3", len(l))
				}
			}
			for i := 0; i < 3; i++ {
				g := uint32(i + 1)
				for _, l := range lists {
					if l[i].Gen != g {
						t.Fatalf("generation %d expected", g)
					}
				}
				k, err := u.IdentityKeyMLDSA(g)
				checkML("user identity", k, err, sv.User.IdentityMLDSA[i])
				kk, err := u.UnwrapKeyHybrid(g)
				checkKEM("user hybrid unwrap", kk, err, sv.User.UnwrapHybrid[i])
				k, err = p.IdentityKeyMLDSA(g)
				checkML("platform identity", k, err, sv.Platform.IdentityMLDSA[i])
				k, err = p.AdminKeyMLDSA(g)
				checkML("platform admin", k, err, sv.Platform.AdminMLDSA[i])
				k, err = p.IngestKeyMLDSA(g)
				checkML("platform ingest", k, err, sv.Platform.IngestMLDSA[i])
			}
		})
	}
}

// TestSigHybridVectors: the hybrid signature under every short name,
// note included, byte for byte (deterministic ML-DSA).
func TestSigHybridVectors(t *testing.T) {
	var v struct {
		Seed       string `json:"seed"`
		Ed25519    string `json:"ed25519_public"`
		MLDSA      string `json:"mldsa65_public"`
		Body       string `json:"body"`
		Signatures []struct {
			Domain string `json:"domain"`
			Sig    string `json:"sig"`
		} `json:"signatures"`
	}
	readJSON(t, "testdata/sig_hybrid_vectors.json", &v)
	pub, err := NewHybridPublicKey(unhex(t, v.Ed25519), unhex(t, v.MLDSA))
	if err != nil {
		t.Fatal(err)
	}
	var seed Seed
	copy(seed[:], unhex(t, v.Seed))
	k, err := DeriveUser(&seed).HybridIdentityKey(1)
	if err != nil {
		t.Fatal(err)
	}
	if !k.Public().Equal(pub) {
		t.Fatal("key differs from vector")
	}
	body := unhex(t, v.Body)
	seen := map[string]bool{}
	for _, s := range v.Signatures {
		sig := unhex(t, s.Sig)
		if !VerifyHybrid(pub, s.Domain, body, sig) {
			t.Fatalf("%s: vector does not verify", s.Domain)
		}
		again, err := SignHybrid(k, s.Domain, body)
		if err != nil || !bytes.Equal(again, sig) {
			t.Fatalf("%s: signing does not reproduce the vector", s.Domain)
		}
		seen[s.Domain] = true
	}
	for _, d := range allHybridDomains {
		if !seen[d] {
			t.Fatalf("no vector for %q", d)
		}
	}
	if len(v.Signatures) != len(allHybridDomains) {
		t.Fatal("unexpected vectors")
	}
}

// TestCertHybridVectors: hybrid user-gen, platform-cert and
// platform-succ, decoded, verified in their form, re-encoded and
// re-created byte for byte.
func TestCertHybridVectors(t *testing.T) {
	var v struct {
		Seed                     string   `json:"seed"`
		RootPub                  string   `json:"root_pub"`
		RootMLDSAPub             string   `json:"root_mldsa_pub"`
		Generations              []string `json:"generations"`
		PlatformIdentityPub      string   `json:"platform_identity_pub"`
		PlatformIdentityMLDSAPub string   `json:"platform_identity_mldsa_pub"`
		IngestCert               string   `json:"ingest_cert"`
		AdminCert                string   `json:"admin_cert"`
		PlatformSuccession       string   `json:"platform_succession"`
	}
	readJSON(t, "testdata/cert_hybrid_vectors.json", &v)
	var seed Seed
	copy(seed[:], unhex(t, v.Seed))
	u := DeriveUser(&seed)
	root, err := u.HybridRootKey()
	if err != nil {
		t.Fatal(err)
	}
	rootPub, err := NewHybridPublicKey(unhex(t, v.RootPub), unhex(t, v.RootMLDSAPub))
	if err != nil || !root.Public().Equal(rootPub) {
		t.Fatalf("root differs from vector: %v", err)
	}
	rs := SignerKey{Ed25519: rootPub.Ed25519, MLDSA: rootPub.MLDSA}
	if len(v.Generations) != 3 {
		t.Fatal("three generations")
	}
	var chain []*GenerationCert
	for i, h := range v.Generations {
		enc := unhex(t, h)
		c, err := DecodeGenerationCert(enc)
		if err != nil {
			t.Fatalf("generation %d: %v", i+1, err)
		}
		if !c.IsHybrid() {
			t.Fatalf("generation %d is not hybrid", i+1)
		}
		if err := c.VerifyBy(rs); err != nil {
			t.Fatalf("generation %d: %v", i+1, err)
		}
		if err := c.Verify(rootPub.Ed25519); err == nil {
			t.Fatalf("generation %d: the Ed25519 check accepted a hybrid certificate", i+1)
		}
		if re, _ := c.Encode(); !bytes.Equal(re, enc) {
			t.Fatalf("generation %d: re-encoding differs", i+1)
		}
		id, _ := u.HybridIdentityKey(c.Gen)
		uw, _ := u.UnwrapKey(c.Gen)
		uh, _ := u.UnwrapKeyHybrid(c.Gen)
		again, err := NewHybridGenerationCert(root, c.Gen, id.Public(), uw.PublicKey(), uh.PublicKey(), c.Created)
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := again.Encode(); !bytes.Equal(b, enc) {
			t.Fatalf("generation %d: re-creating does not reproduce the vector", i+1)
		}
		chain = append(chain, c)
	}
	if err := VerifyGenerationChainBy(rs, chain); err != nil {
		t.Fatal(err)
	}
	p := DerivePlatform(&seed)
	pid, _ := p.HybridIdentityKey(1)
	idPub, err := NewHybridPublicKey(unhex(t, v.PlatformIdentityPub), unhex(t, v.PlatformIdentityMLDSAPub))
	if err != nil || !pid.Public().Equal(idPub) {
		t.Fatalf("platform identity differs from vector: %v", err)
	}
	ids := SignerKey{Ed25519: idPub.Ed25519, MLDSA: idPub.MLDSA}
	ing, _ := p.HybridIngestKey(1)
	adm, _ := p.HybridAdminKey(1)
	for name, tc := range map[string]struct {
		hex string
		key *HybridPrivateKey
	}{"ingest": {v.IngestCert, ing}, "admin": {v.AdminCert, adm}} {
		enc := unhex(t, tc.hex)
		c, err := DecodePlatformCert(enc)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := c.VerifyBy(ids); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := c.Verify(idPub.Ed25519); err == nil {
			t.Fatalf("%s: the Ed25519 check accepted a hybrid certificate", name)
		}
		if re, _ := c.Encode(); !bytes.Equal(re, enc) {
			t.Fatalf("%s: re-encoding differs", name)
		}
		if !c.Key().MLDSA.Equal(tc.key.Public().MLDSA) || !c.Key().Ed25519.Equal(tc.key.Ed25519.Public()) {
			t.Fatalf("%s certifies another key", name)
		}
		again, err := NewHybridPlatformCert(pid, c.IdentityGen, c.Role, c.Gen, tc.key.Public(), c.ValidFrom)
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := again.Encode(); !bytes.Equal(b, enc) {
			t.Fatalf("%s: re-creating does not reproduce the vector", name)
		}
	}
	enc := unhex(t, v.PlatformSuccession)
	s, err := DecodePlatformSuccession(enc)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyBy(ids, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(idPub.Ed25519, 1); err == nil {
		t.Fatal("the Ed25519 check accepted a hybrid succession")
	}
	if re, _ := s.Encode(); !bytes.Equal(re, enc) {
		t.Fatal("succession re-encoding differs")
	}
	pid2, _ := p.HybridIdentityKey(2)
	if !s.Key().MLDSA.Equal(pid2.Public().MLDSA) || !s.Key().Ed25519.Equal(pid2.Ed25519.Public().(ed25519.PublicKey)) {
		t.Fatal("succession names another key")
	}
}

// TestKeystoreV2Vector: the key store of version 2 opens with Argon2id,
// holds the vector's seeds, and seals again to the same bytes.
func TestKeystoreV2Vector(t *testing.T) {
	var v struct {
		Passphrase    string `json:"passphrase"`
		Generation    uint32 `json:"generation"`
		Identity      string `json:"identity_seed"`
		Unwrap        string `json:"unwrap_priv"`
		UnwrapHybrid  string `json:"unwrap_hybrid_seed"`
		IdentityMLDSA string `json:"identity_mldsa_seed"`
		Random        string `json:"random"`
		File          string `json:"file"`
	}
	readJSON(t, "testdata/keystore_v2_vector.json", &v)
	file := unhex(t, v.File)
	k, err := OpenHybridKeystore(file, []byte(v.Passphrase))
	if err != nil {
		t.Fatal(err)
	}
	uh, err := k.UnwrapHybrid.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if k.Generation != v.Generation || !bytes.Equal(k.Identity.Seed(), unhex(t, v.Identity)) ||
		!bytes.Equal(k.Unwrap.Bytes(), unhex(t, v.Unwrap)) || !bytes.Equal(uh, unhex(t, v.UnwrapHybrid)) ||
		!bytes.Equal(k.IdentityMLDSA.Bytes(), unhex(t, v.IdentityMLDSA)) {
		t.Fatal("key store content differs from vector")
	}
	again, err := k.Seal([]byte(v.Passphrase), bytes.NewReader(unhex(t, v.Random)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again, file) {
		t.Fatal("sealing with the fixed randomness does not reproduce the vector")
	}
	if ks, err := OpenKeystore(file, []byte(v.Passphrase)); err == nil || ks != nil {
		t.Fatal("the version 1 reader opened the version 2 vector")
	}
	// The version 1 vector does not open as version 2.
	var v1 struct {
		Passphrase string `json:"passphrase"`
		File       string `json:"file"`
	}
	readJSON(t, "testdata/keystore_vector.json", &v1)
	if ks, err := OpenHybridKeystore(unhex(t, v1.File), []byte(v1.Passphrase)); err == nil || ks != nil {
		t.Fatal("the version 2 reader opened the version 1 vector")
	}
}
