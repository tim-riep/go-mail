package keys

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"fmt"

	"github.com/tim-riep/go-mail/internal/rec"
)

// Signature domains (specification 3.7, version 1.2). Every Ed25519
// signature in the system is over
//
//	"gomail/v1/sig/" || short name || 0x00 || signed bytes
//
// The short name is ASCII without a slash. For records it is the record
// type without the prefix "gomail/v1/rec/", for .gml files the name of the
// file kind. Short names are unique; signedMessage accepts exactly the
// names of the table in 3.7 and nothing else, so a new signed type needs
// a new entry here. Signatures over tree heads of the transparency log
// and by witnesses use golang.org/x/mod/sumdb/note and are not covered.
//
// Signers with a hybrid key (version 1.5) sign in the hybrid form of
// hybrid.go under the same short names; the reserved short name "note"
// exists only there. Sign and Verify are the Ed25519 form and stay
// unchanged.
const (
	sigPrefix = "gomail/v1/sig/"
	recPrefix = "gomail/v1/rec/"

	DomainPlatformCert       = "platform-cert" // admin or ingest certificate, by the platform identity
	DomainPlatformSuccession = "platform-succ" // succession of the platform identity, by the previous generation
	DomainUserGen            = "user-gen"      // generation certificate of a user, by the user root
	DomainEpoch              = "epoch"         // epoch.rec, by the identity of the creating member
	DomainAddress            = "address"       // address assignment, by the admin key
	DomainCheckpoint         = "checkpoint"    // client note on a tree head, by the user identity
	DomainUser               = "user"          // user.rec, by the user root
	DomainInvite             = "invite"        // invitation code with expiry, by the admin key
	DomainWrapAccept         = "wrap-accept"   // countersignature of a member over its own wrap, by its identity
	DomainMail               = "mail"          // .gml files (3.4)
	DomainMeta               = "meta"
	DomainPending            = "pending"
	DomainWrap               = "wrap"
	DomainIndex              = "index"
)

// domains is the table of 3.7.
var domains = [...]string{
	DomainPlatformCert, DomainPlatformSuccession, DomainUserGen, DomainEpoch,
	DomainAddress, DomainCheckpoint, DomainUser, DomainInvite, DomainWrapAccept,
	DomainMail, DomainMeta, DomainPending, DomainWrap, DomainIndex,
}

// KnownDomain reports whether d is a short name of the table in 3.7.
func KnownDomain(d string) bool {
	for _, k := range domains {
		if d == k {
			return true
		}
	}
	return false
}

// RecordDomain returns the short name of a record type: the type without
// the prefix "gomail/v1/rec/" (3.7). It fails if the type has no such
// prefix or the short name is not in the table of 3.7.
func RecordDomain(s *rec.Schema) (string, error) {
	if s == nil || len(s.Type) <= len(recPrefix) || s.Type[:len(recPrefix)] != recPrefix {
		return "", fmt.Errorf("%w: not a record type", ErrDomain)
	}
	d := s.Type[len(recPrefix):]
	if !KnownDomain(d) {
		return "", fmt.Errorf("%w: record type is not a signed type", ErrDomain)
	}
	return d, nil
}

// signedMessage returns the bytes that are signed for domain and body.
func signedMessage(domain string, body []byte) ([]byte, error) {
	if !KnownDomain(domain) {
		return nil, fmt.Errorf("%w: unknown short name", ErrDomain)
	}
	msg := make([]byte, 0, len(sigPrefix)+len(domain)+1+len(body))
	msg = append(msg, sigPrefix...)
	msg = append(msg, domain...)
	msg = append(msg, 0)
	return append(msg, body...), nil
}

// Sign returns the Ed25519 signature of body under domain.
func Sign(priv ed25519.PrivateKey, domain string, body []byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: private key has wrong length", ErrSignature)
	}
	msg, err := signedMessage(domain, body)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(priv, msg), nil
}

// Verify reports whether sig is a valid signature of body under domain.
// Invalid keys, domains or signature lengths never verify.
func Verify(pub ed25519.PublicKey, domain string, body, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	msg, err := signedMessage(domain, body)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, msg, sig)
}

// GenerationCertSchema is the record of a user generation (2.2). The
// signature (field 6) is made by the user's root key over the record
// without that field, under DomainUserGen (3.7). The record type carries
// the short name of 3.7 ("user-gen").
//
// Version 1.5 (3.8) adds fields 7 unwrap_hybrid_pub (MLKEM768-X25519)
// and 8 identity_mldsa_pub (ML-DSA-65), signed with the record. They are
// optional in the schema; a generation has both or neither. With them
// the signature is hybrid (3373 bytes), without them Ed25519 (64 bytes):
// the schema bounds field 6 by the larger length and the decoder checks
// the exact one. Field 3 stays required. Encodings without fields 7 and
// 8 are byte-identical to those of phase 0.
var GenerationCertSchema = rec.MustSchema("gomail/v1/rec/user-gen",
	rec.Field{Num: 1, Name: "gen", Kind: rec.U32, Required: true},
	rec.Field{Num: 2, Name: "identity_pub", Kind: rec.Bytes, Size: ed25519.PublicKeySize, Required: true},
	rec.Field{Num: 3, Name: "unwrap_pub", Kind: rec.Bytes, Size: 32, Required: true},
	rec.Field{Num: 4, Name: "created", Kind: rec.I64, Required: true},
	rec.Field{Num: 5, Name: "revokes", Kind: rec.U32},
	rec.Field{Num: 6, Name: "sig", Kind: rec.Bytes, MaxLen: HybridSignatureSize},
	rec.Field{Num: 7, Name: "unwrap_hybrid_pub", Kind: rec.Bytes, Size: HybridKEMPublicKeySize},
	rec.Field{Num: 8, Name: "identity_mldsa_pub", Kind: rec.Bytes, Size: MLDSAPublicKeySize},
)

// GenerationCert certifies the identity and unwrap keys of one generation
// of a user. Generation n > 1 revokes generation n-1 in the same step.
// A generation of a hybrid user also certifies its hybrid unwrap key and
// its ML-DSA identity key (both set or both nil) and is signed by the
// hybrid root.
type GenerationCert struct {
	Gen              uint32
	IdentityPub      ed25519.PublicKey
	UnwrapPub        *ecdh.PublicKey
	Created          int64            // milliseconds since 1970 UTC
	Revokes          uint32           // generation revoked by this one; 0 for generation 1
	Signature        []byte           // by the root key
	UnwrapHybridPub  hpke.PublicKey   // field 7, MLKEM768-X25519; nil if not hybrid
	IdentityMLDSAPub *mldsa.PublicKey // field 8, ML-DSA-65; nil if not hybrid
}

// NewGenerationCert creates and signs the certificate of generation gen.
func NewGenerationCert(root ed25519.PrivateKey, gen uint32, identityPub ed25519.PublicKey, unwrapPub *ecdh.PublicKey, created int64) (*GenerationCert, error) {
	c := &GenerationCert{Gen: gen, IdentityPub: identityPub, UnwrapPub: unwrapPub, Created: created}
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
	sig, err := Sign(root, DomainUserGen, tbs)
	if err != nil {
		return nil, err
	}
	c.Signature = sig
	return c, nil
}

// validate checks the structural rules of 2.2 on generations.
func (c *GenerationCert) validate() error {
	if c == nil {
		return fmt.Errorf("%w: nil", ErrCert)
	}
	if c.Gen == 0 {
		return fmt.Errorf("%w: generations start at 1", ErrGeneration)
	}
	if c.Gen == 1 && c.Revokes != 0 {
		return fmt.Errorf("%w: generation 1 revokes nothing", ErrGeneration)
	}
	if c.Gen > 1 && c.Revokes != c.Gen-1 {
		return fmt.Errorf("%w: generation %d must revoke exactly generation %d", ErrGeneration, c.Gen, c.Gen-1)
	}
	if len(c.IdentityPub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: identity key has wrong length", ErrCert)
	}
	if c.UnwrapPub == nil || c.UnwrapPub.Curve() != ecdh.X25519() {
		return fmt.Errorf("%w: unwrap key is not X25519", ErrCert)
	}
	if (c.UnwrapHybridPub == nil) != (c.IdentityMLDSAPub == nil) {
		return fmt.Errorf("%w: fields 7 and 8 come only together", ErrCert)
	}
	if c.UnwrapHybridPub != nil && !validHybridKEMPub(c.UnwrapHybridPub) {
		return fmt.Errorf("%w: hybrid unwrap key is not MLKEM768-X25519", ErrCert)
	}
	if c.IdentityMLDSAPub != nil && !validMLDSAPub(c.IdentityMLDSAPub) {
		return fmt.Errorf("%w: identity key is not ML-DSA-65", ErrCert)
	}
	return nil
}

// IsHybrid reports whether c is a generation of a hybrid user: it
// carries fields 7 and 8 and a hybrid signature. Whether a generation
// must be hybrid follows from its user.rec (2.2, 3.5 rule 9); that is
// decided by the caller.
func (c *GenerationCert) IsHybrid() bool {
	return c != nil && c.UnwrapHybridPub != nil && c.IdentityMLDSAPub != nil
}

// Identity returns the identity key certified by c in its form: hybrid
// for a hybrid generation, Ed25519 alone otherwise. Use it only after
// the certificate has been verified.
func (c *GenerationCert) Identity() SignerKey {
	if c.IsHybrid() {
		return SignerKey{Ed25519: c.IdentityPub, MLDSA: c.IdentityMLDSAPub}
	}
	return SignerKey{Ed25519: c.IdentityPub}
}

// sigSize is the length of the signature in the form of c.
func (c *GenerationCert) sigSize() int {
	if c.IsHybrid() {
		return HybridSignatureSize
	}
	return ed25519.SignatureSize
}

// toRecord builds the record, with the signature field if withSig.
func (c *GenerationCert) toRecord(withSig bool) *rec.Record {
	r := rec.New(GenerationCertSchema).
		SetU32(1, c.Gen).
		SetBytes(2, c.IdentityPub).
		SetBytes(3, c.UnwrapPub.Bytes()).
		SetI64(4, c.Created)
	if c.Revokes != 0 {
		r.SetU32(5, c.Revokes)
	}
	if withSig {
		r.SetBytes(6, c.Signature)
	}
	if c.UnwrapHybridPub != nil {
		r.SetBytes(7, c.UnwrapHybridPub.Bytes())
	}
	if c.IdentityMLDSAPub != nil {
		r.SetBytes(8, c.IdentityMLDSAPub.Bytes())
	}
	return r
}

// Encode returns the canonical encoding including the signature.
func (c *GenerationCert) Encode() ([]byte, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	if len(c.Signature) != c.sigSize() {
		return nil, fmt.Errorf("%w: missing signature or signature not in the form of the certificate", ErrCert)
	}
	b, err := c.toRecord(true).Encode()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCert, err)
	}
	return b, nil
}

// DecodeGenerationCert parses a certificate and checks its structure. It
// does not verify the signature; call Verify with the root public key.
func DecodeGenerationCert(data []byte) (*GenerationCert, error) {
	r, err := rec.Decode(GenerationCertSchema, data)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCert, err)
	}
	if !r.Has(6) {
		return nil, fmt.Errorf("%w: missing signature", ErrCert)
	}
	if r.Has(5) && r.U32(5) == 0 {
		// An explicit "revokes 0" encodes the same certificate as an absent
		// field; only the absent form is canonical.
		return nil, fmt.Errorf("%w: revokes 0", ErrGeneration)
	}
	pub, err := ecdh.X25519().NewPublicKey(r.Bytes(3))
	if err != nil {
		return nil, fmt.Errorf("%w: unwrap key: %v", ErrCert, err)
	}
	c := &GenerationCert{
		Gen:         r.U32(1),
		IdentityPub: ed25519.PublicKey(r.Bytes(2)),
		UnwrapPub:   pub,
		Created:     r.I64(4),
		Revokes:     r.U32(5),
		Signature:   r.Bytes(6),
	}
	if r.Has(7) != r.Has(8) {
		return nil, fmt.Errorf("%w: fields 7 and 8 come only together", ErrCert)
	}
	if r.Has(7) {
		uh, err := hpke.MLKEM768X25519().NewPublicKey(r.Bytes(7))
		if err != nil {
			return nil, fmt.Errorf("%w: hybrid unwrap key: %v", ErrCert, err)
		}
		ml, err := newMLDSAPub(r.Bytes(8))
		if err != nil {
			return nil, err
		}
		c.UnwrapHybridPub, c.IdentityMLDSAPub = uh, ml
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	// The length of the signature follows from fields 7 and 8.
	if len(c.Signature) != c.sigSize() {
		return nil, fmt.Errorf("%w: signature not in the form of the certificate", ErrCert)
	}
	return c, nil
}

// Verify checks the structure and the Ed25519 root signature. It is the
// check of the Ed25519 form and rejects every hybrid certificate with
// ErrForm instead of checking only its Ed25519 part; use VerifyBy for
// hybrid users.
func (c *GenerationCert) Verify(rootPub ed25519.PublicKey) error {
	if err := c.validate(); err != nil {
		return err
	}
	if c.IsHybrid() {
		return fmt.Errorf("%w: hybrid generation certificate (use VerifyBy)", ErrForm)
	}
	tbs, err := c.toRecord(false).Encode()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCert, err)
	}
	if !Verify(rootPub, DomainUserGen, tbs, c.Signature) {
		return fmt.Errorf("%w: generation certificate", ErrSignature)
	}
	return nil
}

// VerifyGenerationChain checks that certs are the complete, contiguous
// generations 1..n of a user, each signed by rootPub and each revoking its
// predecessor. Gaps, jumps, duplicates and reordering are rejected. It
// is the check of the Ed25519 form: a hybrid generation is rejected
// (ErrForm); use VerifyGenerationChainBy for hybrid users.
func VerifyGenerationChain(rootPub ed25519.PublicKey, certs []*GenerationCert) error {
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
		if err := c.Verify(rootPub); err != nil {
			return err
		}
	}
	return nil
}

// Role of a certified platform key.
type Role uint8

const (
	RoleAdmin  Role = 1
	RoleIngest Role = 2
)

// PlatformCertSchema is the record of a platform admin or ingest key
// certificate (2.3, version 1.1): role, generation, public key,
// generation of the issuing identity, valid from, signature. It is
// signed by the platform identity under DomainPlatformCert over the
// record without field 6.
//
// Version 1.5 (3.8) adds field 7 pub_mldsa, the ML-DSA-65 part of a
// hybrid key, signed with the record. A hybrid identity certifies only
// keys with field 7 and signs hybrid (3373 bytes); an Ed25519 identity
// certifies only keys without it and signs with Ed25519 (64 bytes)
// (2.3). Field 7 thus fixes the length of field 6, which the schema
// bounds by the larger one.
var PlatformCertSchema = rec.MustSchema("gomail/v1/rec/platform-cert",
	rec.Field{Num: 1, Name: "role", Kind: rec.U8, Required: true},
	rec.Field{Num: 2, Name: "gen", Kind: rec.U32, Required: true},
	rec.Field{Num: 3, Name: "pub", Kind: rec.Bytes, Size: ed25519.PublicKeySize, Required: true},
	rec.Field{Num: 4, Name: "identity_gen", Kind: rec.U32, Required: true},
	rec.Field{Num: 5, Name: "valid_from", Kind: rec.I64, Required: true},
	rec.Field{Num: 6, Name: "sig", Kind: rec.Bytes, MaxLen: HybridSignatureSize},
	rec.Field{Num: 7, Name: "pub_mldsa", Kind: rec.Bytes, Size: MLDSAPublicKeySize},
)

// PlatformCert certifies an admin or ingest key of generation Gen. It
// names the generation of the identity key that signed it, so a client
// knows which identity to verify it with. ValidFrom is in milliseconds
// since 1970 UTC. PubMLDSA is set exactly for a hybrid key.
type PlatformCert struct {
	Role        Role
	Gen         uint32
	Pub         ed25519.PublicKey
	IdentityGen uint32
	ValidFrom   int64
	Signature   []byte
	PubMLDSA    *mldsa.PublicKey // field 7; nil if not hybrid
}

// NewPlatformCert signs a certificate for pub with the identity key of
// generation identityGen.
func NewPlatformCert(identity ed25519.PrivateKey, identityGen uint32, role Role, gen uint32, pub ed25519.PublicKey, validFrom int64) (*PlatformCert, error) {
	c := &PlatformCert{Role: role, Gen: gen, Pub: pub, IdentityGen: identityGen, ValidFrom: validFrom}
	if err := c.validate(); err != nil {
		return nil, err
	}
	tbs, err := c.toRecord(false).Encode()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCert, err)
	}
	sig, err := Sign(identity, DomainPlatformCert, tbs)
	if err != nil {
		return nil, err
	}
	c.Signature = sig
	return c, nil
}

func (c *PlatformCert) validate() error {
	if c == nil {
		return fmt.Errorf("%w: nil", ErrCert)
	}
	if c.Role != RoleAdmin && c.Role != RoleIngest {
		return fmt.Errorf("%w: unknown role", ErrCert)
	}
	if err := checkGeneration(c.Gen); err != nil {
		return err
	}
	if err := checkGeneration(c.IdentityGen); err != nil {
		return err
	}
	if len(c.Pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: public key has wrong length", ErrCert)
	}
	if c.PubMLDSA != nil && !validMLDSAPub(c.PubMLDSA) {
		return fmt.Errorf("%w: field 7 is not an ML-DSA-65 key", ErrCert)
	}
	return nil
}

// IsHybrid reports whether c certifies a hybrid key (field 7). Such a
// certificate is signed by a hybrid identity.
func (c *PlatformCert) IsHybrid() bool { return c != nil && c.PubMLDSA != nil }

// Key returns the certified key in its form: hybrid with field 7,
// Ed25519 alone otherwise. Use it only after the certificate has been
// verified.
func (c *PlatformCert) Key() SignerKey {
	return SignerKey{Ed25519: c.Pub, MLDSA: c.PubMLDSA}
}

func (c *PlatformCert) sigSize() int {
	if c.IsHybrid() {
		return HybridSignatureSize
	}
	return ed25519.SignatureSize
}

func (c *PlatformCert) toRecord(withSig bool) *rec.Record {
	r := rec.New(PlatformCertSchema).
		SetU8(1, uint8(c.Role)).
		SetU32(2, c.Gen).
		SetBytes(3, c.Pub).
		SetU32(4, c.IdentityGen).
		SetI64(5, c.ValidFrom)
	if withSig {
		r.SetBytes(6, c.Signature)
	}
	if c.PubMLDSA != nil {
		r.SetBytes(7, c.PubMLDSA.Bytes())
	}
	return r
}

// Encode returns the canonical encoding including the signature.
func (c *PlatformCert) Encode() ([]byte, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	if len(c.Signature) != c.sigSize() {
		return nil, fmt.Errorf("%w: missing signature or signature not in the form of the certificate", ErrCert)
	}
	b, err := c.toRecord(true).Encode()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCert, err)
	}
	return b, nil
}

// DecodePlatformCert parses a certificate and checks its structure. It
// does not verify the signature.
func DecodePlatformCert(data []byte) (*PlatformCert, error) {
	r, err := rec.Decode(PlatformCertSchema, data)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCert, err)
	}
	if !r.Has(6) {
		return nil, fmt.Errorf("%w: missing signature", ErrCert)
	}
	c := &PlatformCert{
		Role:        Role(r.U8(1)),
		Gen:         r.U32(2),
		Pub:         ed25519.PublicKey(r.Bytes(3)),
		IdentityGen: r.U32(4),
		ValidFrom:   r.I64(5),
		Signature:   r.Bytes(6),
	}
	if r.Has(7) {
		pk, err := newMLDSAPub(r.Bytes(7))
		if err != nil {
			return nil, err
		}
		c.PubMLDSA = pk
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	if len(c.Signature) != c.sigSize() {
		return nil, fmt.Errorf("%w: signature not in the form of the certificate", ErrCert)
	}
	return c, nil
}

// Verify checks the structure and the signature by identityPub, which
// must be the identity key of generation c.IdentityGen. It is the check
// of the Ed25519 form and rejects every hybrid certificate with ErrForm
// instead of checking only its Ed25519 part; use VerifyBy.
func (c *PlatformCert) Verify(identityPub ed25519.PublicKey) error {
	if err := c.validate(); err != nil {
		return err
	}
	if c.IsHybrid() {
		return fmt.Errorf("%w: hybrid platform certificate (use VerifyBy)", ErrForm)
	}
	tbs, err := c.toRecord(false).Encode()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCert, err)
	}
	if !Verify(identityPub, DomainPlatformCert, tbs, c.Signature) {
		return fmt.Errorf("%w: platform certificate", ErrSignature)
	}
	return nil
}

// PlatformSuccessionSchema is the record by which platform identity
// generation n-1 names its successor n (2.3, version 1.1,
// "identity-<gen>.succ"): new generation, new public identity key, valid
// from, signature of the previous generation under
// DomainPlatformSuccession over the record without field 4.
//
// Version 1.5 (3.8) adds field 5 pub_mldsa, the ML-DSA-65 part of a
// hybrid successor, signed with the record. A hybrid identity names only
// a hybrid successor and signs hybrid; an Ed25519 identity names only an
// Ed25519 successor (2.3). Field 5 thus fixes the length of field 4.
var PlatformSuccessionSchema = rec.MustSchema("gomail/v1/rec/platform-succ",
	rec.Field{Num: 1, Name: "gen", Kind: rec.U32, Required: true},
	rec.Field{Num: 2, Name: "pub", Kind: rec.Bytes, Size: ed25519.PublicKeySize, Required: true},
	rec.Field{Num: 3, Name: "valid_from", Kind: rec.I64, Required: true},
	rec.Field{Num: 4, Name: "sig", Kind: rec.Bytes, MaxLen: HybridSignatureSize},
	rec.Field{Num: 5, Name: "pub_mldsa", Kind: rec.Bytes, Size: MLDSAPublicKeySize},
)

// PlatformSuccession is the regular hand-over from platform identity
// generation Gen-1 to Gen. It is not usable after a compromise of Gen-1;
// that case is handled by a client update (2.3). PubMLDSA is set exactly
// for a hybrid successor.
type PlatformSuccession struct {
	Gen       uint32
	Pub       ed25519.PublicKey
	ValidFrom int64
	Signature []byte
	PubMLDSA  *mldsa.PublicKey // field 5; nil if not hybrid
}

// NewPlatformSuccession signs the succession to generation gen with the
// identity key of generation gen-1.
func NewPlatformSuccession(prev ed25519.PrivateKey, gen uint32, pub ed25519.PublicKey, validFrom int64) (*PlatformSuccession, error) {
	s := &PlatformSuccession{Gen: gen, Pub: pub, ValidFrom: validFrom}
	if err := s.validate(); err != nil {
		return nil, err
	}
	tbs, err := s.toRecord(false).Encode()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCert, err)
	}
	sig, err := Sign(prev, DomainPlatformSuccession, tbs)
	if err != nil {
		return nil, err
	}
	s.Signature = sig
	return s, nil
}

func (s *PlatformSuccession) validate() error {
	if s == nil {
		return fmt.Errorf("%w: nil", ErrCert)
	}
	if s.Gen < 2 {
		return fmt.Errorf("%w: a successor generation is at least 2", ErrGeneration)
	}
	if len(s.Pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: public key has wrong length", ErrCert)
	}
	if s.PubMLDSA != nil && !validMLDSAPub(s.PubMLDSA) {
		return fmt.Errorf("%w: field 5 is not an ML-DSA-65 key", ErrCert)
	}
	return nil
}

// IsHybrid reports whether s names a hybrid successor (field 5). Such a
// succession is signed by a hybrid identity.
func (s *PlatformSuccession) IsHybrid() bool { return s != nil && s.PubMLDSA != nil }

// Key returns the identity key of the successor in its form. Use it only
// after the succession has been verified.
func (s *PlatformSuccession) Key() SignerKey {
	return SignerKey{Ed25519: s.Pub, MLDSA: s.PubMLDSA}
}

func (s *PlatformSuccession) sigSize() int {
	if s.IsHybrid() {
		return HybridSignatureSize
	}
	return ed25519.SignatureSize
}

func (s *PlatformSuccession) toRecord(withSig bool) *rec.Record {
	r := rec.New(PlatformSuccessionSchema).
		SetU32(1, s.Gen).
		SetBytes(2, s.Pub).
		SetI64(3, s.ValidFrom)
	if withSig {
		r.SetBytes(4, s.Signature)
	}
	if s.PubMLDSA != nil {
		r.SetBytes(5, s.PubMLDSA.Bytes())
	}
	return r
}

// Encode returns the canonical encoding including the signature.
func (s *PlatformSuccession) Encode() ([]byte, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	if len(s.Signature) != s.sigSize() {
		return nil, fmt.Errorf("%w: missing signature or signature not in the form of the succession", ErrCert)
	}
	b, err := s.toRecord(true).Encode()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCert, err)
	}
	return b, nil
}

// DecodePlatformSuccession parses a succession record without verifying
// the signature.
func DecodePlatformSuccession(data []byte) (*PlatformSuccession, error) {
	r, err := rec.Decode(PlatformSuccessionSchema, data)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCert, err)
	}
	if !r.Has(4) {
		return nil, fmt.Errorf("%w: missing signature", ErrCert)
	}
	s := &PlatformSuccession{Gen: r.U32(1), Pub: ed25519.PublicKey(r.Bytes(2)), ValidFrom: r.I64(3), Signature: r.Bytes(4)}
	if r.Has(5) {
		pk, err := newMLDSAPub(r.Bytes(5))
		if err != nil {
			return nil, err
		}
		s.PubMLDSA = pk
	}
	if err := s.validate(); err != nil {
		return nil, err
	}
	if len(s.Signature) != s.sigSize() {
		return nil, fmt.Errorf("%w: signature not in the form of the succession", ErrCert)
	}
	return s, nil
}

// Verify checks that s names the generation directly after prevGen and
// is signed by prevPub, the identity key of generation prevGen. It is
// the check of the Ed25519 form and rejects every hybrid succession with
// ErrForm instead of checking only its Ed25519 part; use VerifyBy.
func (s *PlatformSuccession) Verify(prevPub ed25519.PublicKey, prevGen uint32) error {
	if err := s.validate(); err != nil {
		return err
	}
	if s.IsHybrid() {
		return fmt.Errorf("%w: hybrid succession (use VerifyBy)", ErrForm)
	}
	if s.Gen != prevGen+1 {
		return fmt.Errorf("%w: generation %d does not follow %d", ErrGeneration, s.Gen, prevGen)
	}
	tbs, err := s.toRecord(false).Encode()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCert, err)
	}
	if !Verify(prevPub, DomainPlatformSuccession, tbs, s.Signature) {
		return fmt.Errorf("%w: identity succession", ErrSignature)
	}
	return nil
}
