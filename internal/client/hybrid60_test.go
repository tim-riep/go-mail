package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/store"
	"github.com/tim-riep/go-mail/internal/translog"
)

// Task 60 (P3b): until hybrid cosignatures can be verified (P6) the
// client refuses a pin with hybrid witnesses (translog.ErrHybridWitness,
// from the constructor of witness verifiers), and its identityKey never
// gives the Ed25519 part of a hybrid identity.

func mlPub60(t testing.TB, label string) *mldsa.PublicKey {
	t.Helper()
	s := sha256.Sum256([]byte("client test mldsa65 " + label))
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), s[:])
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}

func edPub60(b byte) ed25519.PublicKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
}

func hybridPin60(t testing.TB) *store.PlatformPin {
	t.Helper()
	id := mlPub60(t, "id1")
	p := &store.PlatformPin{Gen: 1, Pub: edPub60(1), PubMLDSA: id, Origin: "gomail-test", MinWitnesses: 1,
		Witnesses:  []store.Witness{{Name: "w1", Pub: edPub60(2), PubMLDSA: mlPub60(t, "w1")}},
		Identities: []store.PlatformIdentity{{Gen: 1, Pub: edPub60(1), PubMLDSA: id}}}
	b, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	d, err := store.DecodePlatformPin(b)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestHybridPinRefused(t *testing.T) {
	cfg := &Config{Pin: hybridPin60(t)}
	if _, err := cfg.verifier(); !errors.Is(err, translog.ErrHybridWitness) {
		t.Fatalf("pin with hybrid witnesses: %v", err)
	}
	if _, err := openLog(cfg, &state{}, true); !errors.Is(err, translog.ErrHybridWitness) {
		t.Fatalf("openLog with a hybrid pin: %v", err)
	}
	c := &Client{cfg: *cfg}
	if _, err := c.identityKey(1); !errors.Is(err, ErrPlatform) || !errors.Is(err, keys.ErrForm) {
		t.Fatalf("identityKey under a hybrid pin: %v", err)
	}
	// A pin without ML-DSA keys gives its Verifier as before.
	ed := &store.PlatformPin{Gen: 1, Pub: edPub60(1), Origin: "gomail-test", MinWitnesses: 1,
		Witnesses:  []store.Witness{{Name: "w1", Pub: edPub60(2)}},
		Identities: []store.PlatformIdentity{{Gen: 1, Pub: edPub60(1)}}}
	v, err := (&Config{Pin: ed}).verifier()
	if err != nil || v.Identity.PubMLDSA != nil || len(v.Witnesses) != 1 {
		t.Fatalf("verifier of an Ed25519 pin: %v", err)
	}
	c = &Client{cfg: Config{Pin: ed}}
	if k, err := c.identityKey(1); err != nil || !k.Equal(edPub60(1)) {
		t.Fatalf("identityKey under an Ed25519 pin: %v", err)
	}
}
