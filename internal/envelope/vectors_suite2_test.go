package envelope

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"go/build"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tim-riep/go-mail/internal/keys"
)

// suite2VectorFile mirrors testdata/suite2/vectors.json written by
// testdata/gen (suite2.go). The files are the same cases as suite 1.
type suite2VectorFile struct {
	Suite           uint8  `json:"suite"`
	RecipientSeed   string `json:"recipient_seed"`
	RecipientPub    string `json:"recipient_pub"`
	RecipientID     string `json:"recipient_id"`
	RecipientGen    uint32 `json:"recipient_gen"`
	SignerSeed      string `json:"signer_seed"`
	SignerMLDSASeed string `json:"signer_mldsa_seed"`
	SignerMLDSAPub  string `json:"signer_mldsa_pub"`
	SignerID        string `json:"signer_id"`
	SignerGen       uint32 `json:"signer_gen"`
	Files           []struct {
		Name         string `json:"name"`
		File         string `json:"file"`
		Size         int    `json:"size"`
		Signed       bool   `json:"signed"`
		Kind         uint8  `json:"kind"`
		MailboxID    string `json:"mailbox_id"`
		Epoch        uint32 `json:"epoch"`
		FileID       string `json:"file_id"`
		Created      int64  `json:"created"`
		Version      uint32 `json:"version"`
		Random       string `json:"random"`
		PlaintextSHA string `json:"plaintext_sha256"`
		NoncePrefix  string `json:"nonce_prefix"`
		Blocks       int    `json:"blocks"`
		BlockSHA256  string `json:"blocks_sha256"`
		HeaderBytes  string `json:"header"`
	} `json:"files"`
}

func loadSuite2Vectors(t testing.TB) suite2VectorFile {
	t.Helper()
	raw, err := os.ReadFile("testdata/suite2/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v suite2VectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// suite2VectorKeys returns the recipient key, the hybrid signer and its
// resolver of the suite 2 vectors. The public keys must equal the
// recorded ones byte for byte (deterministic derivation from the seeds).
func suite2VectorKeys(t testing.TB, v suite2VectorFile) (RecipientKey, *keys.HybridPrivateKey, [16]byte, func(SignerRef) (*keys.HybridPublicKey, error)) {
	t.Helper()
	priv, err := hpke.MLKEM768X25519().NewPrivateKey(unhex(t, v.RecipientSeed))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(priv.PublicKey().Bytes(), unhex(t, v.RecipientPub)) || len(priv.PublicKey().Bytes()) != keys.HybridKEMPublicKeySize {
		t.Fatal("recipient public key differs from the vector")
	}
	key := RecipientKey{Type: RecipientEpochContent, Gen: v.RecipientGen, HybridPrivateKey: priv}
	copy(key.ID[:], unhex(t, v.RecipientID))
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), unhex(t, v.SignerMLDSASeed))
	if err != nil {
		t.Fatal(err)
	}
	signer := &keys.HybridPrivateKey{Ed25519: ed25519.NewKeyFromSeed(unhex(t, v.SignerSeed)), MLDSA: ml}
	pub := signer.Public()
	if pub == nil || !bytes.Equal(pub.MLDSA.Bytes(), unhex(t, v.SignerMLDSAPub)) {
		t.Fatal("signer ML-DSA public key differs from the vector")
	}
	var signerID [16]byte
	copy(signerID[:], unhex(t, v.SignerID))
	resolve := func(ref SignerRef) (*keys.HybridPublicKey, error) {
		if ref.Type == SignerIngest && ref.ID == signerID && ref.Gen == v.SignerGen {
			return pub, nil
		}
		return nil, ErrSigner
	}
	return key, signer, signerID, resolve
}

// TestSuite2Vectors opens every suite 2 vector, compares the
// deterministic parts byte for byte (header, blocks, recipient metadata,
// the hybrid signature by signing again) and decrypts the rest. The
// files are fixed: every change of the toolchain must still open them
// (PQ-Q4).
func TestSuite2Vectors(t *testing.T) {
	v := loadSuite2Vectors(t)
	if v.Suite != uint8(Suite2) || len(v.Files) != 10 {
		t.Fatalf("suite %d, %d files", v.Suite, len(v.Files))
	}
	s1 := loadVectors(t)
	key, signer, signerID, resolve := suite2VectorKeys(t, v)
	for i, fv := range v.Files {
		t.Run(fv.Name, func(t *testing.T) {
			// The same cases as suite 1.
			if c := s1.Files[i]; c.Name != fv.Name || c.Size != fv.Size || c.Signed != fv.Signed || c.Kind != fv.Kind || c.Version != fv.Version {
				t.Fatalf("case differs from suite 1: %s", c.Name)
			}
			data, err := os.ReadFile(filepath.Join("testdata", "suite2", fv.File))
			if err != nil {
				t.Fatal(err)
			}
			f, pt, err := Open(data, OpenOptions{ExpectedSuite: Suite2, Key: key, ResolveHybridSigner: resolve, AllowUnsigned: !fv.Signed})
			if err != nil {
				t.Fatal(err)
			}
			if f.Suite != Suite2 || len(pt) != fv.Size || !bytes.Equal(pt, pattern(fv.Size)) {
				t.Fatal("suite or plaintext differs")
			}
			if sum := sha256.Sum256(pt); hex.EncodeToString(sum[:]) != fv.PlaintextSHA {
				t.Fatal("plaintext hash differs")
			}
			if uint8(f.Header.Kind) != fv.Kind || f.Header.Epoch != fv.Epoch || f.Header.Created != fv.Created || f.Header.Version != fv.Version ||
				hex.EncodeToString(f.Header.MailboxID[:]) != fv.MailboxID || hex.EncodeToString(f.Header.FileID[:]) != fv.FileID ||
				hex.EncodeToString(f.Header.NoncePrefix[:]) != fv.NoncePrefix || hex.EncodeToString(f.headerBytes) != fv.HeaderBytes {
				t.Fatalf("header differs: %+v", f.Header)
			}
			if len(f.Recipients) != 1 || f.Recipients[0].Type != key.Type || f.Recipients[0].ID != key.ID || f.Recipients[0].Gen != key.Gen ||
				len(f.Recipients[0].Enc) != encSizeSuite2 || len(f.Recipients[0].WrappedKey) != wrappedKeySize {
				t.Fatal("recipient metadata differs")
			}
			h := sha256.New()
			for _, b := range f.blocks {
				h.Write(b)
			}
			if len(f.blocks) != fv.Blocks || hex.EncodeToString(h.Sum(nil)) != fv.BlockSHA256 {
				t.Fatal("block ciphertexts differ")
			}
			if !bytes.Equal(f.Bytes(), data) {
				t.Fatal("re-serialization differs")
			}
			if (f.Trailer != nil) != fv.Signed {
				t.Fatal("signature presence")
			}
			if fv.Signed {
				// Deterministic hybrid signature: signing the signed
				// structure again gives the trailer byte for byte.
				if f.Trailer.Signer != (SignerRef{Type: SignerIngest, ID: signerID, Gen: v.SignerGen}) {
					t.Fatal("signer differs")
				}
				signed, err := f.signedBytes(f.Trailer.Signer, nil)
				if err != nil {
					t.Fatal(err)
				}
				again, err := keys.SignHybrid(signer, Kind(fv.Kind).String(), signed)
				if err != nil || !bytes.Equal(again, f.Trailer.Signature) {
					t.Fatal("hybrid signature is not the deterministic one")
				}
				if err := f.VerifySignature(signer.Ed25519.Public().(ed25519.PublicKey), nil); err == nil {
					t.Fatal("VerifySignature accepted a file of suite 2")
				}
			}
			// Re-sealing with the recorded randomness reproduces header
			// and blocks.
			sealOpts := SealOptions{Suite: Suite2, Rand: bytes.NewReader(unhex(t, fv.Random))}
			if fv.Signed {
				sealOpts.Signer = &Signer{Type: SignerIngest, ID: signerID, Gen: v.SignerGen, Key: signer.Ed25519, MLDSA: signer.MLDSA}
			}
			hdr := Header{Kind: Kind(fv.Kind), Epoch: fv.Epoch, Created: fv.Created, Version: fv.Version}
			copy(hdr.MailboxID[:], unhex(t, fv.MailboxID))
			copy(hdr.FileID[:], unhex(t, fv.FileID))
			again, err := Seal(hdr, []Recipient{{Type: key.Type, ID: key.ID, Gen: key.Gen, HybridPublicKey: key.HybridPrivateKey.PublicKey()}}, pt, &sealOpts)
			if err != nil {
				t.Fatal(err)
			}
			fa, err := Parse(again)
			if err != nil || !bytes.Equal(fa.headerBytes, f.headerBytes) || len(fa.blocks) != len(f.blocks) {
				t.Fatal("re-sealed header differs")
			}
			for i := range f.blocks {
				if !bytes.Equal(fa.blocks[i], f.blocks[i]) {
					t.Fatalf("re-sealed block %d differs", i)
				}
			}
			// The suite 2 file never opens as suite 1, neither by the
			// expected suite nor with the suite byte changed.
			if _, _, err := Open(data, OpenOptions{ExpectedSuite: Suite1, Key: key, ResolveHybridSigner: resolve, AllowUnsigned: true}); err == nil {
				t.Fatal("opened with suite 1 expected")
			}
			d := append([]byte(nil), data...)
			d[5] = byte(Suite1)
			if _, err := Parse(d); err == nil {
				t.Fatal("suite byte 1 accepted")
			}
		})
	}
}

// hpkeVectorFile is the layout of an HPKE test vector (RFC 9180 and the
// vectors of the Go toolchain), reduced to the fields used here.
type hpkeVectorFile struct {
	Source       string `json:"source"`
	SourceSHA256 string `json:"source_sha256"`
	Mode         int    `json:"mode"`
	KEM          int    `json:"kem_id"`
	KDF          int    `json:"kdf_id"`
	AEAD         int    `json:"aead_id"`
	Info         string `json:"info"`
	IKMR         string `json:"ikmR"`
	SKR          string `json:"skRm"`
	PKR          string `json:"pkRm"`
	Enc          string `json:"enc"`
	Encryptions  []struct {
		AAD   string `json:"aad"`
		CT    string `json:"ct"`
		Nonce string `json:"nonce"`
		PT    string `json:"pt"`
	} `json:"encryptions"`
	Exports []struct {
		Context string `json:"exporter_context"`
		L       int    `json:"L"`
		Value   string `json:"exported_value"`
	} `json:"exports"`
}

// openHPKEVector checks a vector of KEM 0x647a: skRm gives pkRm, enc has
// the length of suite 2, every encryption opens in sequence and every
// export matches; a changed ciphertext fails.
func openHPKEVector(t *testing.T, v hpkeVectorFile, aead hpke.AEAD) {
	t.Helper()
	kem := hpke.MLKEM768X25519()
	if v.Mode != 0 || v.KEM != hybridKEMID || kem.ID() != hybridKEMID || v.KDF != int(hpke.HKDFSHA256().ID()) || v.AEAD != int(aead.ID()) {
		t.Fatalf("vector is for another suite: %d %#x %d %d", v.Mode, v.KEM, v.KDF, v.AEAD)
	}
	sk, err := kem.NewPrivateKey(unhex(t, v.SKR))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sk.PublicKey().Bytes(), unhex(t, v.PKR)) || len(unhex(t, v.PKR)) != keys.HybridKEMPublicKeySize {
		t.Fatal("NewPrivateKey(skRm) does not give pkRm")
	}
	if v.IKMR != "" {
		dk, err := kem.DeriveKeyPair(unhex(t, v.IKMR))
		if err != nil || !bytes.Equal(dk.PublicKey().Bytes(), unhex(t, v.PKR)) {
			t.Fatal("DeriveKeyPair(ikmR) does not give pkRm")
		}
	}
	if len(unhex(t, v.Enc)) != encSizeSuite2 {
		t.Fatalf("enc of %d bytes", len(unhex(t, v.Enc)))
	}
	r, err := hpke.NewRecipient(unhex(t, v.Enc), sk, hpke.HKDFSHA256(), aead, unhex(t, v.Info))
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Encryptions) == 0 {
		t.Fatal("no encryptions")
	}
	for i, e := range v.Encryptions {
		pt, err := r.Open(unhex(t, e.AAD), unhex(t, e.CT))
		if err != nil {
			t.Fatalf("encryption %d: %v", i, err)
		}
		if !bytes.Equal(pt, unhex(t, e.PT)) {
			t.Fatalf("encryption %d: plaintext differs", i)
		}
	}
	for i, e := range v.Exports {
		got, err := r.Export(string(unhex(t, e.Context)), e.L)
		if err != nil || !bytes.Equal(got, unhex(t, e.Value)) {
			t.Fatalf("export %d differs: %v", i, err)
		}
	}
	// A changed ciphertext or enc fails.
	r2, _ := hpke.NewRecipient(unhex(t, v.Enc), sk, hpke.HKDFSHA256(), aead, unhex(t, v.Info))
	ct := unhex(t, v.Encryptions[0].CT)
	ct[0] ^= 1
	if _, err := r2.Open(unhex(t, v.Encryptions[0].AAD), ct); err == nil {
		t.Fatal("changed ciphertext accepted")
	}
	enc := unhex(t, v.Enc)
	enc[len(enc)-1] ^= 1
	if r3, err := hpke.NewRecipient(enc, sk, hpke.HKDFSHA256(), aead, unhex(t, v.Info)); err == nil {
		if _, err := r3.Open(unhex(t, v.Encryptions[0].AAD), unhex(t, v.Encryptions[0].CT)); err == nil {
			t.Fatal("changed enc accepted")
		}
	}
}

// TestHPKEVectorsSuite2Toolchain is the regression test of the
// crypto/hpke integration for KEM 0x647a with the vector of the toolchain
// (KDF 1, AEAD 3 = ChaCha20-Poly1305; there is none with AES-256-GCM,
// PQ-Q3). The copy in testdata/hpke is compared with the toolchain's
// file where that is readable.
func TestHPKEVectorsSuite2Toolchain(t *testing.T) {
	const name = "testdata/hpke/hpke_pq_mlkem768x25519_hkdfsha256_chacha20poly1305_base.json"
	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var v hpkeVectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(v.Source, "hpke-pq.json") || v.KDF != 1 || v.AEAD != 3 {
		t.Fatalf("source %q, kdf %d, aead %d", v.Source, v.KDF, v.AEAD)
	}
	openHPKEVector(t, v, hpke.ChaCha20Poly1305())

	path := filepath.Join(build.Default.GOROOT, "src", "crypto", "hpke", "testdata", "hpke-pq.json")
	orig, err := os.ReadFile(path)
	if err != nil {
		t.Logf("toolchain vectors not readable (%v); the copy alone is used", err)
		return
	}
	var all []json.RawMessage
	if err := json.Unmarshal(orig, &all); err != nil {
		t.Fatal(err)
	}
	var mine map[string]json.RawMessage
	if err := json.Unmarshal(raw, &mine); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range all {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(e, &fields); err != nil {
			t.Fatal(err)
		}
		var c hpkeVectorFile
		if err := json.Unmarshal(e, &c); err != nil {
			t.Fatal(err)
		}
		if c.KEM != hybridKEMID || c.KDF != 1 || c.AEAD != 3 {
			continue
		}
		found = true
		// Every field of the toolchain's entry is in the copy, unchanged.
		for k, val := range fields {
			if !jsonEqual(t, val, mine[k]) {
				t.Fatalf("field %s differs from %s", k, path)
			}
		}
		if len(mine) != len(fields)+3 { // comment, source, source_sha256
			t.Fatalf("copy has %d fields, toolchain entry %d", len(mine), len(fields))
		}
	}
	if !found {
		t.Fatalf("no entry (0x647a, 1, 3) in %s", path)
	}
}

func jsonEqual(t *testing.T, a, b json.RawMessage) bool {
	t.Helper()
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	xa, _ := json.Marshal(x)
	ya, _ := json.Marshal(y)
	return bytes.Equal(xa, ya)
}

// TestHPKEVectorSuite2Fixed decrypts the own fixed vector of the suite of
// suite 2 (0x647a, HKDF-SHA256, AES-256-GCM), written once by
// testdata/gen and kept: a change of MLKEM768X25519 in a later toolchain
// shows here (PQ-Q3, PQ-Q4).
func TestHPKEVectorSuite2Fixed(t *testing.T) {
	raw, err := os.ReadFile("testdata/hpke/gomail_mlkem768x25519_hkdfsha256_aes256gcm_base.json")
	if err != nil {
		t.Fatal(err)
	}
	var v hpkeVectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if v.KDF != 1 || v.AEAD != 2 || len(v.Encryptions) != 3 || len(v.Exports) != 1 {
		t.Fatalf("kdf %d, aead %d, %d encryptions, %d exports", v.KDF, v.AEAD, len(v.Encryptions), len(v.Exports))
	}
	// The info is the wrap info of a recipient entry (3.2).
	id := sha256.Sum256([]byte("envelope vector id fixed hpke vector"))
	var ref recipientRef
	ref.Type, ref.Gen = RecipientEpochContent, 1
	copy(ref.ID[:], id[:16])
	if !bytes.Equal(unhex(t, v.Info), wrapInfo(ref)) {
		t.Fatal("info is not the wrap info")
	}
	openHPKEVector(t, v, hpke.AES256GCM())
}
