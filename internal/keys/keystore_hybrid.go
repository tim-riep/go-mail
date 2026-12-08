package keys

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"fmt"
	"io"

	"github.com/tim-riep/go-mail/internal/rec"
)

// HybridKeystore is the decrypted content of a key store of version 2
// (specification 2.2 and 3.8): the private keys of the current generation
// of a hybrid user. Besides the Ed25519 identity and the X25519 unwrap
// key it holds the ML-DSA-65 identity and the MLKEM768-X25519 unwrap key,
// stored as their 32-byte seeds (fields 5 and 4). The client checks all
// four keys against user.rec when it opens the key store (2.2).
type HybridKeystore struct {
	Generation    uint32
	Identity      ed25519.PrivateKey
	Unwrap        *ecdh.PrivateKey
	IdentityMLDSA *mldsa.PrivateKey
	UnwrapHybrid  hpke.PrivateKey
}

// IdentityKey returns the hybrid identity key (Identity and
// IdentityMLDSA). It shares the key material with k.
func (k *HybridKeystore) IdentityKey() *HybridPrivateKey {
	if k == nil {
		return nil
	}
	return &HybridPrivateKey{Ed25519: k.Identity, MLDSA: k.IdentityMLDSA}
}

// Zero overwrites the Ed25519 identity key and drops the other keys. The
// bytes inside ecdh.PrivateKey, hpke.PrivateKey and mldsa.PrivateKey
// cannot be overwritten through their APIs; they stay in memory until
// collected. In particular the slice returned by the Bytes method of the
// hybrid unwrap key is the key's own seed and is never overwritten (D04).
func (k *HybridKeystore) Zero() {
	if k == nil {
		return
	}
	Wipe(k.Identity)
	k.Unwrap = nil
	k.IdentityMLDSA = nil
	k.UnwrapHybrid = nil
}

// content checks k and encodes the content record of version 2. The
// caller wipes the result. The seed of the hybrid unwrap key is copied
// with bytes.Clone before use: Bytes of an hpke.PrivateKey returns the
// key's own seed, which must never be overwritten; only the copy is
// wiped. Encoding the same key store twice gives the same bytes.
func (k *HybridKeystore) content() ([]byte, error) {
	if k == nil {
		return nil, fmt.Errorf("%w: nil key store", ErrKeystore)
	}
	if err := checkGeneration(k.Generation); err != nil {
		return nil, err
	}
	if len(k.Identity) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: identity key has wrong length", ErrKeystore)
	}
	if k.Unwrap == nil || k.Unwrap.Curve() != ecdh.X25519() {
		return nil, fmt.Errorf("%w: unwrap key is not X25519", ErrKeystore)
	}
	if !validMLDSAPriv(k.IdentityMLDSA) {
		return nil, fmt.Errorf("%w: identity key is not ML-DSA-65", ErrKeystore)
	}
	if k.UnwrapHybrid == nil || k.UnwrapHybrid.KEM().ID() != HybridKEMID {
		return nil, fmt.Errorf("%w: hybrid unwrap key is not MLKEM768-X25519", ErrKeystore)
	}
	own, err := k.UnwrapHybrid.Bytes()
	if err != nil {
		return nil, fmt.Errorf("%w: hybrid unwrap key has no seed: %v", ErrKeystore, err)
	}
	if len(own) != 32 {
		return nil, fmt.Errorf("%w: hybrid unwrap seed has wrong length", ErrKeystore)
	}
	unwrapHybrid := bytes.Clone(own)
	defer Wipe(unwrapHybrid)
	identitySeed := k.Identity.Seed() // a copy
	defer Wipe(identitySeed)
	unwrap := k.Unwrap.Bytes() // a copy
	defer Wipe(unwrap)
	identityMLDSA := k.IdentityMLDSA.Bytes() // a copy
	defer Wipe(identityMLDSA)
	b, err := rec.New(KeystoreContentSchema).
		SetU32(1, k.Generation).
		SetBytes(2, identitySeed).
		SetBytes(3, unwrap).
		SetBytes(4, unwrapHybrid).
		SetBytes(5, identityMLDSA).
		Encode()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKeystore, err)
	}
	return b, nil
}

// Seal encrypts the key store as version 2 under passphrase with the
// specification's KDF parameters. Salt and nonce come from r, or
// crypto/rand if r is nil.
func (k *HybridKeystore) Seal(passphrase []byte, r io.Reader) ([]byte, error) {
	return k.seal(passphrase, r, DefaultKDFParams, argon2idKDF)
}

func (k *HybridKeystore) seal(passphrase []byte, r io.Reader, p KDFParams, kdf kdfFunc) ([]byte, error) {
	body, err := k.content()
	if err != nil {
		return nil, err
	}
	defer Wipe(body)
	return sealBodyVersion(KeystoreVersionHybrid, body, passphrase, r, p, kdf)
}

// OpenHybridKeystore decrypts a key store of version 2 with passphrase.
// A key store of version 1 is rejected with ErrKeystore and ErrForm
// before the KDF runs; open it with OpenKeystore. A version 2 content
// without field 4 or 5 is rejected.
func OpenHybridKeystore(data, passphrase []byte) (*HybridKeystore, error) {
	return openHybridKeystore(data, passphrase, argon2idKDF)
}

func openHybridKeystore(data, passphrase []byte, kdf kdfFunc) (*HybridKeystore, error) {
	body, err := decryptKeystore(data, passphrase, kdf, KeystoreVersionHybrid)
	if err != nil {
		return nil, err
	}
	defer Wipe(body)
	c, err := rec.Decode(KeystoreContentSchema, body)
	if err != nil {
		return nil, fmt.Errorf("%w: content: %v", ErrKeystore, err)
	}
	if !c.Has(4) || !c.Has(5) {
		return nil, fmt.Errorf("%w: %w: version 2 content without both hybrid seeds", ErrKeystore, ErrForm)
	}
	gen := c.U32(1)
	if err := checkGeneration(gen); err != nil {
		return nil, err
	}
	// The constructors copy their input, so every seed is wiped here.
	idSeed := c.Bytes(2)
	defer Wipe(idSeed)
	uwBytes := c.Bytes(3)
	defer Wipe(uwBytes)
	uhSeed := c.Bytes(4)
	defer Wipe(uhSeed)
	mlSeed := c.Bytes(5)
	defer Wipe(mlSeed)
	uw, err := ecdh.X25519().NewPrivateKey(uwBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: unwrap key: %v", ErrKeystore, err)
	}
	uh, err := hpke.MLKEM768X25519().NewPrivateKey(uhSeed)
	if err != nil {
		return nil, fmt.Errorf("%w: hybrid unwrap key: %v", ErrKeystore, err)
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mlSeed)
	if err != nil {
		return nil, fmt.Errorf("%w: ML-DSA identity key: %v", ErrKeystore, err)
	}
	return &HybridKeystore{
		Generation:    gen,
		Identity:      ed25519.NewKeyFromSeed(idSeed),
		Unwrap:        uw,
		IdentityMLDSA: ml,
		UnwrapHybrid:  uh,
	}, nil
}
