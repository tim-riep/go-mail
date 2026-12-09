//go:build gomail_dev

package ceremony

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tim-riep/go-mail/internal/witness"
)

// Task 60, Nachzug 1: until the hybrid development platform (P7),
// InitDev refuses a witness with an ML-DSA key instead of pinning only
// its Ed25519 part; nothing is written.
func TestInitDevRefusesHybridWitness(t *testing.T) {
	base := t.TempDir()
	pub, _, _ := ed25519.GenerateKey(nil)
	pub2, _, _ := ed25519.GenerateKey(nil)
	for _, ws := range [][]witness.Key{
		{{Name: "w1", Pub: pub, PubMLDSA: ml60(t, "w1")}},
		{{Name: "w1", Pub: pub}, {Name: "w2", Pub: pub2, PubMLDSA: ml60(t, "w2")}},
	} {
		data, kd := filepath.Join(base, "data"), filepath.Join(base, "keys")
		res, err := InitDev(data, kd, time.Now(), ws, len(ws))
		if !errors.Is(err, witness.ErrWitnesses) || res != nil {
			t.Fatalf("%d witnesses: %v", len(ws), err)
		}
		for _, dir := range []string{data, kd} {
			if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s written despite the refused witness", dir)
			}
		}
	}
	// The same witnesses without their ML-DSA part are accepted.
	res, err := InitDev(filepath.Join(base, "data"), filepath.Join(base, "keys"), time.Now(),
		[]witness.Key{{Name: "w1", Pub: pub}}, 1)
	if err != nil || len(res.Pin.Witnesses) != 1 || res.Pin.Witnesses[0].PubMLDSA != nil {
		t.Fatalf("Ed25519 witness: %v", err)
	}
}
