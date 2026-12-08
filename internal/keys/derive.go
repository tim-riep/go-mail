package keys

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

// Salts and labels of the HKDF derivation (specification 2.2 and 2.3).
const (
	SaltUserSeed     = "gomail/v1/user-seed"
	SaltPlatformRoot = "gomail/v1/platform-root"

	LabelUserRoot         = "gomail/v1/user/root"
	LabelUserIdentity     = "gomail/v1/user/identity"
	LabelUserUnwrap       = "gomail/v1/user/unwrap"
	LabelPlatformIdentity = "gomail/v1/platform/identity"
	LabelPlatformAdmin    = "gomail/v1/platform/admin"
	LabelPlatformIngest   = "gomail/v1/platform/ingest"

	// Labels of version 1.5 (2.2 and 2.3) for the keys of hybrid users
	// and hybrid platforms. They stay under gomail/v1/: new labels with
	// an unchanged HKDF are no change of the derivation (2.2, "Seed-Format").
	LabelUserRootMLDSA         = "gomail/v1/user/root-mldsa65"
	LabelUserIdentityMLDSA     = "gomail/v1/user/identity-mldsa65"
	LabelUserUnwrapHybrid      = "gomail/v1/user/unwrap-mlkem768x25519"
	LabelPlatformIdentityMLDSA = "gomail/v1/platform/identity-mldsa65"
	LabelPlatformAdminMLDSA    = "gomail/v1/platform/admin-mldsa65"
	LabelPlatformIngestMLDSA   = "gomail/v1/platform/ingest-mldsa65"
)

// deriver holds the HKDF pseudorandom key extracted from a seed.
type deriver struct {
	prk    []byte
	err    error
	zeroed bool
}

func newDeriver(seed *Seed, salt string) deriver {
	if seed == nil {
		return deriver{err: fmt.Errorf("keys: nil seed")}
	}
	prk, err := hkdf.Extract(sha256.New, seed[:], []byte(salt))
	if err != nil {
		return deriver{err: fmt.Errorf("keys: HKDF-Extract: %w", err)}
	}
	return deriver{prk: prk}
}

// expand derives 32 bytes for label. With gen > 0 the info is
// label || 0x00 || uint32 big endian gen; with gen == 0 (only for the
// user root and the ML-DSA user root) it is the label alone. Callers that take a generation reject
// 0 before calling expand.
func (d *deriver) expand(label string, gen uint32) ([]byte, error) {
	if d.err != nil {
		return nil, d.err
	}
	if d.zeroed {
		return nil, ErrZeroed
	}
	info := []byte(label)
	if gen != 0 {
		info = append(info, 0)
		info = binary.BigEndian.AppendUint32(info, gen)
	}
	out, err := hkdf.Expand(sha256.New, d.prk, string(info), 32)
	if err != nil {
		return nil, fmt.Errorf("keys: HKDF-Expand: %w", err)
	}
	return out, nil
}

func (d *deriver) zero() {
	Wipe(d.prk)
	d.zeroed = true
}

func (d *deriver) ed25519Key(label string, gen uint32) (ed25519.PrivateKey, error) {
	b, err := d.expand(label, gen)
	if err != nil {
		return nil, err
	}
	k := ed25519.NewKeyFromSeed(b)
	Wipe(b)
	return k, nil
}

func (d *deriver) x25519Key(label string, gen uint32) (*ecdh.PrivateKey, error) {
	b, err := d.expand(label, gen)
	if err != nil {
		return nil, err
	}
	k, err := ecdh.X25519().NewPrivateKey(b)
	Wipe(b)
	if err != nil {
		return nil, fmt.Errorf("keys: X25519 key: %w", err)
	}
	return k, nil
}

// mldsaKey derives an ML-DSA-65 key: the 32 bytes are the seed xi of
// FIPS 204, passed to mldsa.NewPrivateKey (2.2). NewPrivateKey copies the
// seed, so the derived bytes are wiped right after.
func (d *deriver) mldsaKey(label string, gen uint32) (*mldsa.PrivateKey, error) {
	b, err := d.expand(label, gen)
	if err != nil {
		return nil, err
	}
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), b)
	Wipe(b)
	if err != nil {
		return nil, fmt.Errorf("keys: ML-DSA-65 key: %w", err)
	}
	return k, nil
}

// hybridKEMKey derives an MLKEM768-X25519 key: the 32 bytes are the seed
// passed to hpke.MLKEM768X25519().NewPrivateKey (2.2); DeriveKeyPair is
// not used. NewPrivateKey copies the seed, so the derived bytes are wiped
// right after. The Bytes method of the result returns the key's own seed
// slice; it is never overwritten (2.2, "Lokale Ablage").
func (d *deriver) hybridKEMKey(label string, gen uint32) (hpke.PrivateKey, error) {
	b, err := d.expand(label, gen)
	if err != nil {
		return nil, err
	}
	k, err := hpke.MLKEM768X25519().NewPrivateKey(b)
	Wipe(b)
	if err != nil {
		return nil, fmt.Errorf("keys: MLKEM768-X25519 key: %w", err)
	}
	return k, nil
}

// hybridKey derives the Ed25519 key of edLabel and the ML-DSA-65 key of
// mlLabel, both of generation gen (0 for none), as one hybrid key.
func (d *deriver) hybridKey(edLabel, mlLabel string, gen uint32) (*HybridPrivateKey, error) {
	ed, err := d.ed25519Key(edLabel, gen)
	if err != nil {
		return nil, err
	}
	ml, err := d.mldsaKey(mlLabel, gen)
	if err != nil {
		Wipe(ed)
		return nil, err
	}
	return &HybridPrivateKey{Ed25519: ed, MLDSA: ml}, nil
}

func checkGeneration(gen uint32) error {
	if gen == 0 {
		return fmt.Errorf("%w: generations start at 1", ErrGeneration)
	}
	return nil
}

// UserRoot derives the keys of a user from the seed (2.2). It holds only
// the HKDF pseudorandom key; Zero it as soon as the needed keys are
// derived.
type UserRoot struct {
	d deriver
}

// DeriveUser prepares the derivation of user keys from seed.
func DeriveUser(seed *Seed) *UserRoot {
	return &UserRoot{d: newDeriver(seed, SaltUserSeed)}
}

// RootKey returns the Ed25519 root key that certifies generations. It is
// never stored; derive it only while the seed is being entered.
func (u *UserRoot) RootKey() (ed25519.PrivateKey, error) {
	return u.d.ed25519Key(LabelUserRoot, 0)
}

// IdentityKey returns the Ed25519 identity key of generation gen.
func (u *UserRoot) IdentityKey(gen uint32) (ed25519.PrivateKey, error) {
	if err := checkGeneration(gen); err != nil {
		return nil, err
	}
	return u.d.ed25519Key(LabelUserIdentity, gen)
}

// UnwrapKey returns the X25519 unwrap key of generation gen.
func (u *UserRoot) UnwrapKey(gen uint32) (*ecdh.PrivateKey, error) {
	if err := checkGeneration(gen); err != nil {
		return nil, err
	}
	return u.d.x25519Key(LabelUserUnwrap, gen)
}

// RootKeyMLDSA returns the ML-DSA-65 root key of a hybrid user (label
// without generation). Like RootKey it is never stored.
func (u *UserRoot) RootKeyMLDSA() (*mldsa.PrivateKey, error) {
	return u.d.mldsaKey(LabelUserRootMLDSA, 0)
}

// IdentityKeyMLDSA returns the ML-DSA-65 identity key of generation gen.
func (u *UserRoot) IdentityKeyMLDSA(gen uint32) (*mldsa.PrivateKey, error) {
	if err := checkGeneration(gen); err != nil {
		return nil, err
	}
	return u.d.mldsaKey(LabelUserIdentityMLDSA, gen)
}

// UnwrapKeyHybrid returns the MLKEM768-X25519 unwrap key of generation
// gen. A recovery recipient derives its hybrid unwrap key the same way,
// with its generation RecoveryGen (2.4).
func (u *UserRoot) UnwrapKeyHybrid(gen uint32) (hpke.PrivateKey, error) {
	if err := checkGeneration(gen); err != nil {
		return nil, err
	}
	return u.d.hybridKEMKey(LabelUserUnwrapHybrid, gen)
}

// HybridRootKey returns the root key of a hybrid user: RootKey and
// RootKeyMLDSA together.
func (u *UserRoot) HybridRootKey() (*HybridPrivateKey, error) {
	return u.d.hybridKey(LabelUserRoot, LabelUserRootMLDSA, 0)
}

// HybridIdentityKey returns the identity key of generation gen of a
// hybrid user: IdentityKey and IdentityKeyMLDSA together.
func (u *UserRoot) HybridIdentityKey(gen uint32) (*HybridPrivateKey, error) {
	if err := checkGeneration(gen); err != nil {
		return nil, err
	}
	return u.d.hybridKey(LabelUserIdentity, LabelUserIdentityMLDSA, gen)
}

// Zero overwrites the derivation key. Further derivations fail with
// ErrZeroed.
func (u *UserRoot) Zero() { u.d.zero() }

// PlatformRoot derives the platform keys from the platform root seed
// (2.3). Only the identity key's public part and the derived admin and
// ingest keys leave the ceremony.
type PlatformRoot struct {
	d deriver
}

// DerivePlatform prepares the derivation of platform keys from seed.
func DerivePlatform(seed *Seed) *PlatformRoot {
	return &PlatformRoot{d: newDeriver(seed, SaltPlatformRoot)}
}

// IdentityKey returns the Ed25519 platform identity key of generation gen.
func (p *PlatformRoot) IdentityKey(gen uint32) (ed25519.PrivateKey, error) {
	if err := checkGeneration(gen); err != nil {
		return nil, err
	}
	return p.d.ed25519Key(LabelPlatformIdentity, gen)
}

// AdminKey returns the Ed25519 admin key of generation gen.
func (p *PlatformRoot) AdminKey(gen uint32) (ed25519.PrivateKey, error) {
	if err := checkGeneration(gen); err != nil {
		return nil, err
	}
	return p.d.ed25519Key(LabelPlatformAdmin, gen)
}

// IngestKey returns the Ed25519 ingest key of generation gen.
func (p *PlatformRoot) IngestKey(gen uint32) (ed25519.PrivateKey, error) {
	if err := checkGeneration(gen); err != nil {
		return nil, err
	}
	return p.d.ed25519Key(LabelPlatformIngest, gen)
}

// IdentityKeyMLDSA returns the ML-DSA-65 platform identity key of
// generation gen. It exists only on a platform with a hybrid pin (2.3).
func (p *PlatformRoot) IdentityKeyMLDSA(gen uint32) (*mldsa.PrivateKey, error) {
	if err := checkGeneration(gen); err != nil {
		return nil, err
	}
	return p.d.mldsaKey(LabelPlatformIdentityMLDSA, gen)
}

// AdminKeyMLDSA returns the ML-DSA-65 admin key of generation gen.
func (p *PlatformRoot) AdminKeyMLDSA(gen uint32) (*mldsa.PrivateKey, error) {
	if err := checkGeneration(gen); err != nil {
		return nil, err
	}
	return p.d.mldsaKey(LabelPlatformAdminMLDSA, gen)
}

// IngestKeyMLDSA returns the ML-DSA-65 ingest key of generation gen.
func (p *PlatformRoot) IngestKeyMLDSA(gen uint32) (*mldsa.PrivateKey, error) {
	if err := checkGeneration(gen); err != nil {
		return nil, err
	}
	return p.d.mldsaKey(LabelPlatformIngestMLDSA, gen)
}

// HybridIdentityKey returns the hybrid platform identity key of
// generation gen: IdentityKey and IdentityKeyMLDSA together.
func (p *PlatformRoot) HybridIdentityKey(gen uint32) (*HybridPrivateKey, error) {
	if err := checkGeneration(gen); err != nil {
		return nil, err
	}
	return p.d.hybridKey(LabelPlatformIdentity, LabelPlatformIdentityMLDSA, gen)
}

// HybridAdminKey returns the hybrid admin key of generation gen.
func (p *PlatformRoot) HybridAdminKey(gen uint32) (*HybridPrivateKey, error) {
	if err := checkGeneration(gen); err != nil {
		return nil, err
	}
	return p.d.hybridKey(LabelPlatformAdmin, LabelPlatformAdminMLDSA, gen)
}

// HybridIngestKey returns the hybrid ingest key of generation gen.
func (p *PlatformRoot) HybridIngestKey(gen uint32) (*HybridPrivateKey, error) {
	if err := checkGeneration(gen); err != nil {
		return nil, err
	}
	return p.d.hybridKey(LabelPlatformIngest, LabelPlatformIngestMLDSA, gen)
}

// Zero overwrites the derivation key. Further derivations fail with
// ErrZeroed.
func (p *PlatformRoot) Zero() { p.d.zero() }
