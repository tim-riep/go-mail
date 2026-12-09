package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"go/build"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// specExpand computes HKDF-Expand for label and generation with the
// formula of 2.2, independent of the package's code.
func specExpand(t *testing.T, seed *Seed, salt, label string, gen uint32) []byte {
	t.Helper()
	prk, err := hkdf.Extract(sha256.New, seed[:], []byte(salt))
	if err != nil {
		t.Fatal(err)
	}
	info := []byte(label)
	if gen != 0 {
		info = append(info, 0)
		info = binary.BigEndian.AppendUint32(info, gen)
	}
	out, err := hkdf.Expand(sha256.New, prk, string(info), 32)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestHybridLabels pins the labels of version 1.5 (2.2 and 2.3).
func TestHybridLabels(t *testing.T) {
	want := map[string]string{
		LabelUserRootMLDSA:         "gomail/v1/user/root-mldsa65",
		LabelUserIdentityMLDSA:     "gomail/v1/user/identity-mldsa65",
		LabelUserUnwrapHybrid:      "gomail/v1/user/unwrap-mlkem768x25519",
		LabelPlatformIdentityMLDSA: "gomail/v1/platform/identity-mldsa65",
		LabelPlatformAdminMLDSA:    "gomail/v1/platform/admin-mldsa65",
		LabelPlatformIngestMLDSA:   "gomail/v1/platform/ingest-mldsa65",
	}
	all := []string{LabelUserRoot, LabelUserIdentity, LabelUserUnwrap, LabelPlatformIdentity, LabelPlatformAdmin, LabelPlatformIngest}
	for got, w := range want {
		if got != w {
			t.Fatalf("label %q, want %q", got, w)
		}
		all = append(all, got)
	}
	// No label contains NUL, and no two labels are equal; so the info
	// strings of different labels never coincide (2.2).
	seen := map[string]bool{}
	for _, l := range all {
		if strings.IndexByte(l, 0) >= 0 || !strings.HasPrefix(l, "gomail/v1/") || seen[l] {
			t.Fatalf("label %q", l)
		}
		seen[l] = true
	}
}

// TestHybridDeriveMatchesSpecFormula: every new key is the conversion of
// 2.2 applied to HKDF-Expand(prk, info, 32): NewPrivateKey of ML-DSA-65
// with the seed xi, NewPrivateKey of MLKEM768-X25519 (not DeriveKeyPair).
func TestHybridDeriveMatchesSpecFormula(t *testing.T) {
	var seed Seed
	for i := range seed {
		seed[i] = byte(3 * i)
	}
	u := DeriveUser(&seed)
	p := DerivePlatform(&seed)
	ml := func(k *mldsa.PrivateKey, err error) []byte {
		if err != nil {
			t.Fatal(err)
		}
		return k.Bytes()
	}
	kem := func(k hpke.PrivateKey, err error) hpke.PrivateKey {
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	if !bytes.Equal(ml(u.RootKeyMLDSA()), specExpand(t, &seed, SaltUserSeed, "gomail/v1/user/root-mldsa65", 0)) {
		t.Fatal("user ML-DSA root")
	}
	for g := uint32(1); g <= 3; g++ {
		if !bytes.Equal(ml(u.IdentityKeyMLDSA(g)), specExpand(t, &seed, SaltUserSeed, "gomail/v1/user/identity-mldsa65", g)) {
			t.Fatal("user ML-DSA identity")
		}
		b := specExpand(t, &seed, SaltUserSeed, "gomail/v1/user/unwrap-mlkem768x25519", g)
		k := kem(u.UnwrapKeyHybrid(g))
		if got, err := k.Bytes(); err != nil || !bytes.Equal(got, b) || k.KEM().ID() != 0x647a {
			t.Fatal("user hybrid unwrap key")
		}
		want, _ := hpke.MLKEM768X25519().NewPrivateKey(b)
		if !bytes.Equal(k.PublicKey().Bytes(), want.PublicKey().Bytes()) || len(k.PublicKey().Bytes()) != HybridKEMPublicKeySize {
			t.Fatal("user hybrid unwrap public key")
		}
		// DeriveKeyPair would give another key.
		dk, _ := hpke.MLKEM768X25519().DeriveKeyPair(b)
		if bytes.Equal(dk.PublicKey().Bytes(), k.PublicKey().Bytes()) {
			t.Fatal("conversion must be NewPrivateKey, not DeriveKeyPair")
		}
		for label, f := range map[string]func(uint32) (*mldsa.PrivateKey, error){
			"gomail/v1/platform/identity-mldsa65": p.IdentityKeyMLDSA,
			"gomail/v1/platform/admin-mldsa65":    p.AdminKeyMLDSA,
			"gomail/v1/platform/ingest-mldsa65":   p.IngestKeyMLDSA,
		} {
			if !bytes.Equal(ml(f(g)), specExpand(t, &seed, SaltPlatformRoot, label, g)) {
				t.Fatalf("platform %s", label)
			}
		}
	}
	// The combined hybrid keys are the Ed25519 key of the old label and the
	// ML-DSA key of the new one, of the same generation.
	hr, err := u.HybridRootKey()
	if err != nil {
		t.Fatal(err)
	}
	r, _ := u.RootKey()
	rm, _ := u.RootKeyMLDSA()
	if !bytes.Equal(hr.Ed25519, r) || !hr.MLDSA.Equal(rm) {
		t.Fatal("hybrid root")
	}
	for g := uint32(1); g <= 2; g++ {
		pairs := []struct {
			h      func(uint32) (*HybridPrivateKey, error)
			ed     func(uint32) (ed25519.PrivateKey, error)
			ml     func(uint32) (*mldsa.PrivateKey, error)
			reject string
		}{
			{u.HybridIdentityKey, u.IdentityKey, u.IdentityKeyMLDSA, "user identity"},
			{p.HybridIdentityKey, p.IdentityKey, p.IdentityKeyMLDSA, "platform identity"},
			{p.HybridAdminKey, p.AdminKey, p.AdminKeyMLDSA, "admin"},
			{p.HybridIngestKey, p.IngestKey, p.IngestKeyMLDSA, "ingest"},
		}
		for _, pr := range pairs {
			h, err := pr.h(g)
			if err != nil {
				t.Fatal(err)
			}
			e, _ := pr.ed(g)
			m, _ := pr.ml(g)
			if !bytes.Equal(h.Ed25519, e) || !h.MLDSA.Equal(m) {
				t.Fatalf("hybrid %s key of generation %d", pr.reject, g)
			}
		}
	}
}

// TestHybridDeriveRejects: generation 0, a nil seed and a zeroed deriver
// give no key.
func TestHybridDeriveRejects(t *testing.T) {
	var seed Seed
	u := DeriveUser(&seed)
	p := DerivePlatform(&seed)
	gen0 := []func() error{
		func() error { _, err := u.IdentityKeyMLDSA(0); return err },
		func() error { _, err := u.UnwrapKeyHybrid(0); return err },
		func() error { _, err := u.HybridIdentityKey(0); return err },
		func() error { _, err := p.IdentityKeyMLDSA(0); return err },
		func() error { _, err := p.AdminKeyMLDSA(0); return err },
		func() error { _, err := p.IngestKeyMLDSA(0); return err },
		func() error { _, err := p.HybridIdentityKey(0); return err },
		func() error { _, err := p.HybridAdminKey(0); return err },
		func() error { _, err := p.HybridIngestKey(0); return err },
	}
	for i, f := range gen0 {
		if err := f(); !errors.Is(err, ErrGeneration) {
			t.Fatalf("case %d: generation 0: %v", i, err)
		}
	}
	nu := DeriveUser(nil)
	np := DerivePlatform(nil)
	if k, err := nu.RootKeyMLDSA(); err == nil || k != nil {
		t.Fatal("ML-DSA root from a nil seed")
	}
	if k, err := nu.UnwrapKeyHybrid(1); err == nil || k != nil {
		t.Fatal("hybrid unwrap key from a nil seed")
	}
	if k, err := nu.HybridRootKey(); err == nil || k != nil {
		t.Fatal("hybrid root from a nil seed")
	}
	if k, err := np.IngestKeyMLDSA(1); err == nil || k != nil {
		t.Fatal("platform key from a nil seed")
	}
	u.Zero()
	p.Zero()
	for i, f := range []func() error{
		func() error { _, err := u.RootKeyMLDSA(); return err },
		func() error { _, err := u.IdentityKeyMLDSA(1); return err },
		func() error { _, err := u.UnwrapKeyHybrid(1); return err },
		func() error { _, err := u.HybridRootKey(); return err },
		func() error { _, err := p.AdminKeyMLDSA(1); return err },
		func() error { _, err := p.HybridIngestKey(1); return err },
	} {
		if err := f(); !errors.Is(err, ErrZeroed) {
			t.Fatalf("case %d: zeroed deriver: %v", i, err)
		}
	}
}

// TestHybridDerivedKeysAreDistinct: the 32 derived bytes differ for
// every label and generation, old labels included, so no bytes serve two
// algorithms (2.2).
func TestHybridDerivedKeysAreDistinct(t *testing.T) {
	var seed Seed
	seed[5] = 9
	seen := map[string]string{}
	add := func(name string, b []byte) {
		if prev, ok := seen[string(b)]; ok {
			t.Fatalf("%s equals %s", name, prev)
		}
		seen[string(b)] = name
	}
	for _, l := range []string{LabelUserRoot, LabelUserRootMLDSA} {
		add(l, specExpand(t, &seed, SaltUserSeed, l, 0))
	}
	for g := uint32(1); g <= 3; g++ {
		for _, l := range []string{LabelUserIdentity, LabelUserUnwrap, LabelUserIdentityMLDSA, LabelUserUnwrapHybrid} {
			add(l, specExpand(t, &seed, SaltUserSeed, l, g))
		}
		for _, l := range []string{LabelPlatformIdentity, LabelPlatformAdmin, LabelPlatformIngest, LabelPlatformIdentityMLDSA, LabelPlatformAdminMLDSA, LabelPlatformIngestMLDSA} {
			add(l, specExpand(t, &seed, SaltPlatformRoot, l, g))
		}
	}
}

// TestHybridKEMVectorFromGoroot is the regression test of
// hpke.MLKEM768X25519().NewPrivateKey against the HPKE vectors of the
// toolchain (KEM 0x647a, skRm -> pkRm). The cases are kept in
// testdata/hpke_pq_mlkem768x25519.json with their source; if the
// toolchain's file is present, the copy is compared with it. The comment
// of that file says "taken unchanged": of the 17 fields of each case of
// hpke-pq.json only 7 are taken (mode, kem_id, kdf_id, aead_id, ikmR,
// skRm, pkRm), their values unchanged; the vector file itself stays as it
// is (review 57, N5).
func TestHybridKEMVectorFromGoroot(t *testing.T) {
	raw, err := os.ReadFile("testdata/hpke_pq_mlkem768x25519.json")
	if err != nil {
		t.Fatal(err)
	}
	type kemCase struct {
		Mode int    `json:"mode"`
		KEM  int    `json:"kem_id"`
		KDF  int    `json:"kdf_id"`
		AEAD int    `json:"aead_id"`
		IKMR string `json:"ikmR"`
		SKR  string `json:"skRm"`
		PKR  string `json:"pkRm"`
	}
	var v struct {
		Source string    `json:"source"`
		Cases  []kemCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) == 0 || !strings.Contains(v.Source, "hpke-pq.json") {
		t.Fatal("no cases or no source")
	}
	kem := hpke.MLKEM768X25519()
	if kem.ID() != 0x647a {
		t.Fatal("KEM identifier")
	}
	for _, c := range v.Cases {
		if c.KEM != 0x647a {
			t.Fatalf("case for KEM %#x", c.KEM)
		}
		sk, err := kem.NewPrivateKey(unhex(t, c.SKR))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sk.PublicKey().Bytes(), unhex(t, c.PKR)) {
			t.Fatalf("kdf %d: NewPrivateKey(skRm) does not give pkRm", c.KDF)
		}
		if b, err := sk.Bytes(); err != nil || !bytes.Equal(b, unhex(t, c.SKR)) {
			t.Fatal("Bytes is not the seed")
		}
		// DeriveKeyPair(ikmR) gives the same key: skRm is its seed.
		dk, err := kem.DeriveKeyPair(unhex(t, c.IKMR))
		if err != nil || !bytes.Equal(dk.PublicKey().Bytes(), unhex(t, c.PKR)) {
			t.Fatal("DeriveKeyPair(ikmR)")
		}
	}
	// Compare the copy with the toolchain's file, where it exists.
	path := filepath.Join(build.Default.GOROOT, "src", "crypto", "hpke", "testdata", "hpke-pq.json")
	orig, err := os.ReadFile(path)
	if err != nil {
		t.Logf("toolchain vectors not readable (%v); the copy alone is used", err)
		return
	}
	var all []kemCase
	if err := json.Unmarshal(orig, &all); err != nil {
		t.Fatal(err)
	}
	var fromGoroot []kemCase
	for _, c := range all {
		if c.KEM == 0x647a {
			fromGoroot = append(fromGoroot, c)
		}
	}
	if len(fromGoroot) != len(v.Cases) {
		t.Fatalf("%d cases in GOROOT, %d in the copy", len(fromGoroot), len(v.Cases))
	}
	for i := range fromGoroot {
		if fromGoroot[i] != v.Cases[i] {
			t.Fatalf("case %d differs from %s", i, path)
		}
	}
}

// TestDeriveThenWipe: the derived bytes are wiped after the conversion
// (the pattern of derive.go), and the keys stay usable because both
// constructors copy their input.
func TestDeriveThenWipe(t *testing.T) {
	b := bytes.Repeat([]byte{0x42}, 32)
	in := bytes.Clone(b)
	kk, err := hpke.MLKEM768X25519().NewPrivateKey(in)
	if err != nil {
		t.Fatal(err)
	}
	mk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), in)
	if err != nil {
		t.Fatal(err)
	}
	pk := kk.PublicKey().Bytes()
	mpk := mk.PublicKey().Bytes()
	Wipe(in)
	if got, _ := kk.Bytes(); !bytes.Equal(got, b) || !bytes.Equal(kk.PublicKey().Bytes(), pk) {
		t.Fatal("hpke key changed with its input")
	}
	if !bytes.Equal(mk.Bytes(), b) || !bytes.Equal(mk.PublicKey().Bytes(), mpk) {
		t.Fatal("ML-DSA key changed with its input")
	}
}
