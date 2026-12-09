package keys

import (
	"crypto/ecdh"
	"crypto/hpke"
	"fmt"
)

// Hybrid certificates (specification 2.2, 2.3 and 3.8, version 1.5).
// The constructors below create records in the hybrid form; the VerifyBy
// methods check records of either form against the key of the signer in
// its form (SignerKey). The expected form of the signature follows from
// that key, which the caller has already verified, never from the length
// of the signature (3.5 rule 8): a hybrid signer is accepted only with a
// hybrid signature, an Ed25519 signer only with an Ed25519 signature,
// and a record of the other form is an error (ErrForm). Since a signer
// certifies only keys of its own form (2.2 "Hybride Benutzer", 2.3
// "Hybride Plattform"), the form of the record must equal the form of the
// signer as well.

func formName(hybrid bool) string {
	if hybrid {
		return "hybrid"
	}
	return "Ed25519"
}

// signerName is formName with its indefinite article, for messages.
func signerName(hybrid bool) string {
	if hybrid {
		return "a hybrid"
	}
	return "an Ed25519"
}

// checkForm checks that a record of form recHybrid with signature sig
// fits signer.
func checkForm(what string, recHybrid bool, sig []byte, signer SignerKey) error {
	if recHybrid != signer.IsHybrid() {
		return fmt.Errorf("%w: %s %s under %s signer", ErrForm, formName(recHybrid), what, signerName(signer.IsHybrid()))
	}
	if len(sig) != signer.SignatureSize() {
		return fmt.Errorf("%w: %s signature is not in the form of the %s signer", ErrForm, what, formName(signer.IsHybrid()))
	}
	return nil
}

// NewHybridGenerationCert creates the certificate of generation gen of a
// hybrid user, signed in hybrid form by the hybrid root. It certifies the
// Ed25519 and ML-DSA-65 identity keys (identity), the X25519 unwrap key
// (field 3 stays required) and the MLKEM768-X25519 unwrap key.
func NewHybridGenerationCert(root *HybridPrivateKey, gen uint32, identity *HybridPublicKey, unwrapPub *ecdh.PublicKey, unwrapHybridPub hpke.PublicKey, created int64) (*GenerationCert, error) {
	if identity == nil || identity.MLDSA == nil || unwrapHybridPub == nil {
		return nil, fmt.Errorf("%w: a hybrid generation needs both hybrid keys", ErrCert)
	}
	c := &GenerationCert{
		Gen: gen, IdentityPub: identity.Ed25519, UnwrapPub: unwrapPub, Created: created,
		UnwrapHybridPub: unwrapHybridPub, IdentityMLDSAPub: identity.MLDSA,
	}
	if gen > 1 {
		c.Revokes = gen - 1
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	tbs, err := c.toRecord(false).Encode()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCert, err)
	}
	sig, err := SignHybrid(root, DomainUserGen, tbs)
	if err != nil {
		return nil, err
	}
	c.Signature = sig
	return c, nil
}

// VerifyBy checks the structure and the signature of c by root, the root
// key of the user in its form: the hybrid root of a hybrid user, the
// Ed25519 root otherwise. A hybrid root accepts only a hybrid generation
// with a hybrid signature, an Ed25519 root only an Ed25519 generation
// with an Ed25519 signature.
func (c *GenerationCert) VerifyBy(root SignerKey) error {
	if err := c.validate(); err != nil {
		return err
	}
	if err := checkForm("generation certificate", c.IsHybrid(), c.Signature, root); err != nil {
		return err
	}
	tbs, err := c.toRecord(false).Encode()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCert, err)
	}
	if !VerifyAs(root, DomainUserGen, tbs, c.Signature) {
		return fmt.Errorf("%w: generation certificate", ErrSignature)
	}
	return nil
}

// VerifyGenerationChainBy is VerifyGenerationChain for a root key in
// either form: certs must be the complete, contiguous generations 1..n,
// each verified with VerifyBy(root). With a hybrid root every generation
// is hybrid, with an Ed25519 root none is.
func VerifyGenerationChainBy(root SignerKey, certs []*GenerationCert) error {
	if len(certs) == 0 {
		return fmt.Errorf("%w: no generations", ErrGeneration)
	}
	for i, c := range certs {
		if c == nil {
			return fmt.Errorf("%w: nil certificate at %d", ErrCert, i)
		}
		if want := uint32(i + 1); c.Gen != want {
			return fmt.Errorf("%w: expected generation %d at position %d", ErrGeneration, want, i)
		}
		if err := c.VerifyBy(root); err != nil {
			return err
		}
	}
	return nil
}

// NewHybridPlatformCert signs a certificate for the hybrid key pub with
// the hybrid identity key of generation identityGen. A hybrid identity
// certifies only hybrid keys (2.3).
func NewHybridPlatformCert(identity *HybridPrivateKey, identityGen uint32, role Role, gen uint32, pub *HybridPublicKey, validFrom int64) (*PlatformCert, error) {
	if pub == nil || pub.MLDSA == nil {
		return nil, fmt.Errorf("%w: a hybrid identity certifies only hybrid keys", ErrCert)
	}
	c := &PlatformCert{Role: role, Gen: gen, Pub: pub.Ed25519, IdentityGen: identityGen, ValidFrom: validFrom, PubMLDSA: pub.MLDSA}
	if err := c.validate(); err != nil {
		return nil, err
	}
	tbs, err := c.toRecord(false).Encode()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCert, err)
	}
	sig, err := SignHybrid(identity, DomainPlatformCert, tbs)
	if err != nil {
		return nil, err
	}
	c.Signature = sig
	return c, nil
}

// VerifyBy checks the structure and the signature of c by identity, the
// platform identity key of generation c.IdentityGen in its form (from
// the pin or a verified succession). A hybrid identity accepts only a
// certificate of a hybrid key with a hybrid signature, an Ed25519
// identity only a certificate of an Ed25519 key with an Ed25519
// signature.
func (c *PlatformCert) VerifyBy(identity SignerKey) error {
	if err := c.validate(); err != nil {
		return err
	}
	if err := checkForm("platform certificate", c.IsHybrid(), c.Signature, identity); err != nil {
		return err
	}
	tbs, err := c.toRecord(false).Encode()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCert, err)
	}
	if !VerifyAs(identity, DomainPlatformCert, tbs, c.Signature) {
		return fmt.Errorf("%w: platform certificate", ErrSignature)
	}
	return nil
}

// NewHybridPlatformSuccession signs the succession to the hybrid
// identity pub of generation gen with the hybrid identity key of
// generation gen-1. A hybrid identity names only a hybrid successor.
func NewHybridPlatformSuccession(prev *HybridPrivateKey, gen uint32, pub *HybridPublicKey, validFrom int64) (*PlatformSuccession, error) {
	if pub == nil || pub.MLDSA == nil {
		return nil, fmt.Errorf("%w: a hybrid identity names only a hybrid successor", ErrCert)
	}
	s := &PlatformSuccession{Gen: gen, Pub: pub.Ed25519, ValidFrom: validFrom, PubMLDSA: pub.MLDSA}
	if err := s.validate(); err != nil {
		return nil, err
	}
	tbs, err := s.toRecord(false).Encode()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCert, err)
	}
	sig, err := SignHybrid(prev, DomainPlatformSuccession, tbs)
	if err != nil {
		return nil, err
	}
	s.Signature = sig
	return s, nil
}

// VerifyBy checks that s names the generation directly after prevGen and
// is signed by prev, the identity key of generation prevGen in its form.
// A hybrid identity accepts only a hybrid successor with a hybrid
// signature, an Ed25519 identity only an Ed25519 successor with an
// Ed25519 signature.
func (s *PlatformSuccession) VerifyBy(prev SignerKey, prevGen uint32) error {
	if err := s.validate(); err != nil {
		return err
	}
	if s.Gen != prevGen+1 {
		return fmt.Errorf("%w: generation %d does not follow %d", ErrGeneration, s.Gen, prevGen)
	}
	if err := checkForm("succession", s.IsHybrid(), s.Signature, prev); err != nil {
		return err
	}
	tbs, err := s.toRecord(false).Encode()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCert, err)
	}
	if !VerifyAs(prev, DomainPlatformSuccession, tbs, s.Signature) {
		return fmt.Errorf("%w: identity succession", ErrSignature)
	}
	return nil
}
