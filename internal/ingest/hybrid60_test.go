package ingest

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/store"
)

// TestNewRefusesHybridCert (task 60, Rev-50e-2 H4): until the hybrid
// delivery (P4) New refuses a hybrid ingest-<gen>.cert by its form
// (keys.ErrForm with ErrConfig), even when Config.IngestKey is its
// Ed25519 part; the Ed25519 part alone never matches a hybrid
// certificate.
func TestNewRefusesHybridCert(t *testing.T) {
	st, err := store.Init(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	seed, err := keys.NewSeed(nil)
	if err != nil {
		t.Fatal(err)
	}
	root := keys.DerivePlatform(seed)
	defer root.Zero()
	id, err := root.HybridIdentityKey(1)
	if err != nil {
		t.Fatal(err)
	}
	ing, err := root.HybridIngestKey(7)
	if err != nil {
		t.Fatal(err)
	}
	pub := ing.Public()
	c, err := keys.NewHybridPlatformCert(id, 1, keys.RoleIngest, 7, pub, 0)
	if err != nil {
		t.Fatal(err)
	}
	cd, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WritePlatformFile("ingest-7.cert", cd); err != nil {
		t.Fatal(err)
	}
	if err := st.WritePlatformFile("ingest-7.pub", append(append([]byte(nil), pub.Ed25519...), pub.MLDSA.Bytes()...)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.ReadPlatformCertRaw(keys.RoleIngest, 7); err != nil {
		t.Fatalf("the hybrid certificate itself is readable: %v", err)
	}
	_, err = New(Config{Store: st, Log: &fakeLog{}, IngestKey: ing.Ed25519, IngestGen: 7})
	if !errors.Is(err, ErrConfig) || !errors.Is(err, keys.ErrForm) {
		t.Fatalf("New with a hybrid ingest certificate: %v", err)
	}
}
