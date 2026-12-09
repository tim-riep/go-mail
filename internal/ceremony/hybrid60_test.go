package ceremony

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"

	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/store"
	"github.com/tim-riep/go-mail/internal/translog"
	"github.com/tim-riep/go-mail/internal/witness"
)

// Task 60 (P3b): the ceremony carries the ML-DSA keys of identities and
// witnesses into the pin and compares witnesses with both parts; the
// server can read the hybrid key file (ReadHybridKey).

func ml60(t testing.TB, label string) *mldsa.PublicKey {
	t.Helper()
	s := sha256.Sum256([]byte("ceremony test mldsa65 " + label))
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), s[:])
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}

func ed60(t testing.TB) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestReadHybridKey(t *testing.T) {
	seed, err := keys.NewSeed(nil)
	if err != nil {
		t.Fatal(err)
	}
	root := keys.DerivePlatform(seed)
	defer root.Zero()
	k, err := root.HybridIngestKey(3)
	if err != nil {
		t.Fatal(err)
	}
	data, err := store.EncodeHybridPlatformKey(store.KeyRoleIngest, 3, k)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "ingest-3.key")
	if err := store.WritePrivateFileAtomic(path, data); err != nil {
		t.Fatal(err)
	}
	got, gen, err := ReadHybridKey(path, store.KeyRoleIngest)
	if err != nil || gen != 3 || !got.Public().Equal(k.Public()) {
		t.Fatalf("ReadHybridKey: %v", err)
	}
	if _, _, err := ReadHybridKey(path, store.KeyRoleAdmin); err == nil {
		t.Fatal("hybrid key of another role read")
	}
	// The Ed25519 reader refuses the hybrid file, the hybrid reader the
	// Ed25519 file (the form comes from the file, field 4).
	if _, _, err := ReadKey(path, store.KeyRoleIngest); err == nil {
		t.Fatal("ReadKey reads a hybrid key file")
	}
	ed, err := store.EncodePlatformKey(store.KeyRoleIngest, 3, k.Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	edPath := filepath.Join(dir, "ingest-3-ed.key")
	if err := store.WritePrivateFileAtomic(edPath, ed); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadHybridKey(edPath, store.KeyRoleIngest); err == nil {
		t.Fatal("ReadHybridKey reads an Ed25519 key file")
	}
}

func TestPinHybridCeremony(t *testing.T) {
	ids := []translog.Identity{{Gen: 1, Pub: ed60(t), PubMLDSA: ml60(t, "id1")}, {Gen: 2, Pub: ed60(t), PubMLDSA: ml60(t, "id2")}}
	ws := []witness.Key{{Name: "w1", Pub: ed60(t), PubMLDSA: ml60(t, "w1")}}
	p, b, err := newPin(&pinData{Identities: ids, Origin: "gomail.example/log", Witnesses: ws, MinWitnesses: 1})
	if err != nil {
		t.Fatal(err)
	}
	d, err := store.DecodePlatformPin(b)
	if err != nil || !d.IsHybrid() || !d.PubMLDSA.Equal(ids[1].PubMLDSA) || !p.Witnesses[0].PubMLDSA.Equal(ws[0].PubMLDSA) {
		t.Fatalf("hybrid pin of the ceremony: %v", err)
	}
	got, err := PinIdentities(d)
	if err != nil || len(got) != 2 || !got[0].PubMLDSA.Equal(ids[0].PubMLDSA) {
		t.Fatalf("PinIdentities of a hybrid pin: %v", err)
	}
	pw := pinWitnesses(d)
	if len(pw) != 1 || !pw[0].Same(ws[0]) {
		t.Fatal("pinWitnesses drops the ML-DSA key")
	}
	// Mixed forms are refused: hybrid identities with an Ed25519
	// witness (the pin, keys.ErrForm), and mixed identities.
	if _, _, err := newPin(&pinData{Identities: ids, Origin: "gomail.example/log", Witnesses: []witness.Key{{Name: "w1", Pub: ws[0].Pub}}, MinWitnesses: 1}); !errors.Is(err, keys.ErrForm) {
		t.Fatalf("hybrid identities, Ed25519 witness: %v", err)
	}
	mixed := []translog.Identity{{Gen: 1, Pub: ids[0].Pub}, ids[1]}
	if _, _, err := newPin(&pinData{Identities: mixed, Origin: "gomail.example/log", Witnesses: ws, MinWitnesses: 1}); !errors.Is(err, translog.ErrPin) {
		t.Fatalf("mixed identities: %v", err)
	}
	// A witness list that differs only in an ML-DSA key is not the same.
	other := []witness.Key{{Name: "w1", Pub: ws[0].Pub, PubMLDSA: ml60(t, "other")}}
	if sameWitnesses(ws, 1, other, 1) || sameWitnesses(ws, 1, []witness.Key{{Name: "w1", Pub: ws[0].Pub}}, 1) {
		t.Fatal("sameWitnesses ignores the ML-DSA key")
	}
	if !sameWitnesses(ws, 1, pw, 1) {
		t.Fatal("sameWitnesses of equal hybrid lists")
	}
}
