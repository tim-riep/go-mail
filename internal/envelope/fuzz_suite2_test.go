package envelope

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// FuzzParseAndOpenSuite2 is FuzzParseAndOpen for suite 2: on arbitrary
// input Parse never panics, an accepted file re-serializes identically,
// the exact lengths of its suite hold, a hybrid signature of the vector
// signer is valid only on an untouched vector, decryption with the
// hybrid vector key succeeds only with the recorded plaintext, and the
// functions of the other suite always refuse (3.5 rules 2 and 7). The
// corpus holds the suite 2 vectors, the suite 1 vectors and files with a
// changed suite byte; FuzzParseAndOpen gets suite 2 entries through
// testdata/fuzz/FuzzParseAndOpen.
func FuzzParseAndOpenSuite2(f *testing.F) {
	v := loadSuite2Vectors(f)
	key, signer, signerID, _ := suite2VectorKeys(f, v)
	pub := signer.Public()
	expected := map[[16]byte]string{}
	var s2files [][]byte
	for _, fv := range v.Files {
		data, err := os.ReadFile(filepath.Join("testdata", "suite2", fv.File))
		if err != nil {
			f.Fatal(err)
		}
		var id [16]byte
		copy(id[:], unhex(f, fv.FileID))
		expected[id] = fv.PlaintextSHA
		if len(data) < 8192 {
			s2files = append(s2files, data)
		}
		f.Add(data)
	}
	s1, err := filepath.Glob(filepath.Join("testdata", "*.gml"))
	if err != nil || len(s1) == 0 {
		f.Fatalf("suite 1 files: %v", err)
	}
	for _, name := range s1 {
		data, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		if len(data) < 8192 {
			d := append([]byte(nil), data...)
			d[5] = byte(Suite2)
			f.Add(d)
		}
	}
	for _, data := range s2files {
		for _, s := range []byte{0, 1, 3} {
			d := append([]byte(nil), data...)
			d[5] = s
			f.Add(d)
		}
		f.Add(append(append([]byte(nil), data...), ElemTrailer, 0, 0, 0x10, 0x01))
		f.Add(data[:len(data)-1])
	}
	f.Add([]byte("GOML\x01\x02"))
	x25519 := RecipientKey{Type: key.Type, ID: key.ID, Gen: key.Gen, PrivateKey: x25519Key(f, "fuzz")}

	f.Fuzz(func(t *testing.T, data []byte) {
		pf, err := Parse(data)
		if err != nil {
			if pf != nil {
				t.Fatal("file returned with error")
			}
			return
		}
		if !bytes.Equal(pf.Bytes(), data) {
			t.Fatal("accepted file does not re-serialize identically")
		}
		if pf.Suite != Suite1 && pf.Suite != Suite2 {
			t.Fatalf("suite %d accepted", pf.Suite)
		}
		for _, e := range pf.Recipients {
			if len(e.Enc) != pf.Suite.encSize() {
				t.Fatalf("enc of %d bytes in suite %d", len(e.Enc), pf.Suite)
			}
		}
		if pf.Trailer != nil && len(pf.Trailer.Signature) != pf.Suite.signatureSize() {
			t.Fatalf("signature of %d bytes in suite %d", len(pf.Trailer.Signature), pf.Suite)
		}
		if pf.Suite == Suite1 {
			// The functions of suite 2 refuse a file of suite 1.
			if err := pf.VerifyHybridSignature(pub, nil); !errors.Is(err, ErrSuite) {
				t.Fatalf("hybrid verification of suite 1: %v", err)
			}
			if _, err := pf.Decrypt(key); !errors.Is(err, ErrSuite) {
				t.Fatalf("hybrid key on suite 1: %v", err)
			}
			return
		}
		// Suite 2: the functions of suite 1 refuse.
		if err := pf.VerifySignature(signer.Ed25519.Public().(edPublicKey), nil); !errors.Is(err, ErrSuite) {
			t.Fatalf("Ed25519 verification of suite 2: %v", err)
		}
		if _, err := pf.Decrypt(x25519); !errors.Is(err, ErrSuite) {
			t.Fatalf("X25519 key on suite 2: %v", err)
		}
		if pf.Trailer != nil && pf.Trailer.Signer.Type == SignerIngest && pf.Trailer.Signer.ID == signerID && pf.Trailer.Signer.Gen == v.SignerGen {
			if err := pf.VerifyHybridSignature(pub, nil); err == nil {
				want, ok := expected[pf.Header.FileID]
				if !ok {
					t.Fatal("valid signature on an unknown file")
				}
				pt, err := pf.Decrypt(key)
				if err != nil {
					t.Fatal("signed vector does not decrypt")
				}
				if sum := sha256.Sum256(pt); hex.EncodeToString(sum[:]) != want {
					t.Fatal("signed vector decrypts to other content")
				}
			}
		}
		pt, err := pf.Decrypt(key)
		if err != nil {
			if pt != nil {
				t.Fatal("plaintext returned with error")
			}
			return
		}
		want, ok := expected[pf.Header.FileID]
		if !ok {
			t.Fatal("decryption succeeded for an unknown file id")
		}
		if sum := sha256.Sum256(pt); hex.EncodeToString(sum[:]) != want {
			t.Fatal("manipulated file decrypted to different content")
		}
	})
}
