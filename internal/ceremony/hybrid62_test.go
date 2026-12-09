package ceremony

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/store"
	"github.com/tim-riep/go-mail/internal/translog"
	"github.com/tim-riep/go-mail/internal/witness"
)

// Task 62 (P6), decision of the orchestration: since P6 translog opens
// the log of a hybrid pin, but publish checks the form of what it logs
// only from P7 on. Until then OpenLog and Publish refuse a hybrid pin
// (errHybridPin, keys.ErrForm) before they look at anything.
func TestHybridPinLocked(t *testing.T) {
	ids := []translog.Identity{{Gen: 1, Pub: ed60(t), PubMLDSA: ml60(t, "id1")}}
	ws := []witness.Key{{Name: "w1", Pub: ed60(t), PubMLDSA: ml60(t, "w1")}}
	_, b, err := newPin(&pinData{Identities: ids, Origin: "gomail.example/log", Witnesses: ws, MinWitnesses: 1})
	if err != nil {
		t.Fatal(err)
	}
	pin, err := store.DecodePlatformPin(b)
	if err != nil || !pin.IsHybrid() {
		t.Fatalf("hybrid pin: %v", err)
	}
	st, err := store.Init(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLog(st, pin); !errors.Is(err, errHybridPin) || !errors.Is(err, keys.ErrForm) {
		t.Fatalf("OpenLog under a hybrid pin: %v", err)
	}
	if err := Publish(PublishOptions{From: t.TempDir(), Data: st, Pin: pin}); !errors.Is(err, errHybridPin) || !errors.Is(err, keys.ErrForm) {
		t.Fatalf("Publish under a hybrid pin: %v", err)
	}
	// An Ed25519 pin passes the lock: OpenLog of the empty data
	// directory opens the log (no head yet).
	_, eb, err := newPin(&pinData{Identities: []translog.Identity{{Gen: 1, Pub: ids[0].Pub}}, Origin: "gomail.example/log",
		Witnesses: []witness.Key{{Name: "w1", Pub: ws[0].Pub}}, MinWitnesses: 1})
	if err != nil {
		t.Fatal(err)
	}
	ep, err := store.DecodePlatformPin(eb)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLog(st, ep); errors.Is(err, errHybridPin) {
		t.Fatalf("OpenLog under an Ed25519 pin: %v", err)
	}
}
