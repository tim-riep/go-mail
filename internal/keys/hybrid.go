package keys

import (
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"fmt"
)

// Hybrid signatures (specification 3.7, version 1.5). A signer with an
// Ed25519 and an ML-DSA-65 key signs
//
//	M'  = "gomail/v1/hsig/" || short name || 0x00 || signed bytes
//	sig = Ed25519(M') || ML-DSA-65(M', context "gomail/v1/hsig")
//
// with exactly 3373 bytes: 64 bytes Ed25519, then 3309 bytes ML-DSA-65.
// ML-DSA-65 is the pure ML-DSA of FIPS 204 (ML-DSA.Sign and ML-DSA.Verify
// with M' as message and the context as ctx), not HashML-DSA and not the
// variant with an external mu. The signer signs deterministically (rnd =
// 32 zero bytes, SignDeterministic); the verifier does not check that.
// A signature is valid only if both parts hold over M'; no part ever
// suffices alone. M' differs from the message of the Ed25519 form
// ("gomail/v1/sig/") in its eleventh byte, so the Ed25519 part of a
// hybrid signature is never a valid signature of the old form.
//
// Which form a signature must have follows from the already verified key
// of the signer (3.5 rule 8), never from the length of the signature;
// see SignerKey and VerifyAs.
const (
	hsigPrefix = "gomail/v1/hsig/"

	// HybridContext is the ML-DSA context of every hybrid signature
	// (14 bytes).
	HybridContext = "gomail/v1/hsig"

	// DomainNote is the reserved short name of tree heads and
	// cosignatures in hybrid form (3.7). It exists only in the hybrid
	// form: Sign and Verify do not accept it, so there is no Ed25519
	// signature of the old form over "note".
	DomainNote = "note"

	// MLDSAPublicKeySize and MLDSASignatureSize are the sizes of
	// ML-DSA-65 (FIPS 204).
	MLDSAPublicKeySize = mldsa.MLDSA65PublicKeySize // 1952
	MLDSASignatureSize = mldsa.MLDSA65SignatureSize // 3309

	// HybridSignatureSize is the size of a hybrid signature.
	HybridSignatureSize = ed25519.SignatureSize + MLDSASignatureSize // 3373

	// HybridKEMPublicKeySize is the size of an MLKEM768-X25519 public
	// key (HPKE KEM 0x647a).
	HybridKEMPublicKeySize = 1216

	// HybridKEMID is the HPKE identifier of MLKEM768-X25519.
	HybridKEMID = 0x647a
)

// KnownHybridDomain reports whether d is a short name of a hybrid
// signature: a short name of the table in 3.7 or the reserved DomainNote.
func KnownHybridDomain(d string) bool {
	return d == DomainNote || KnownDomain(d)
}

// hybridMessage returns M' for domain and body.
func hybridMessage(domain string, body []byte) ([]byte, error) {
	if !KnownHybridDomain(domain) {
		return nil, fmt.Errorf("%w: unknown short name", ErrDomain)
	}
	msg := make([]byte, 0, len(hsigPrefix)+len(domain)+1+len(body))
	msg = append(msg, hsigPrefix...)
	msg = append(msg, domain...)
	msg = append(msg, 0)
	return append(msg, body...), nil
}

// HybridPrivateKey is the private key of a hybrid signer: an Ed25519 key
// and an ML-DSA-65 key.
type HybridPrivateKey struct {
	Ed25519 ed25519.PrivateKey
	MLDSA   *mldsa.PrivateKey
}

// HybridPublicKey is the public key of a hybrid signer. On records the
// two parts stand in two fields (3.8).
type HybridPublicKey struct {
	Ed25519 ed25519.PublicKey
	MLDSA   *mldsa.PublicKey
}

// validMLDSAPub reports whether pk is a usable ML-DSA-65 public key. A
// zero mldsa.PublicKey has a short encoding and is rejected here before
// its parameters are looked at.
func validMLDSAPub(pk *mldsa.PublicKey) bool {
	return pk != nil && len(pk.Bytes()) == MLDSAPublicKeySize && pk.Parameters() == mldsa.MLDSA65()
}

func validMLDSAPriv(sk *mldsa.PrivateKey) bool {
	return sk != nil && validMLDSAPub(sk.PublicKey())
}

// validHybridKEMPub reports whether pk is an MLKEM768-X25519 public key.
func validHybridKEMPub(pk hpke.PublicKey) bool {
	return pk != nil && pk.KEM().ID() == HybridKEMID && len(pk.Bytes()) == HybridKEMPublicKeySize
}

// Public returns the public key of k, or nil if k is not a valid hybrid
// key.
func (k *HybridPrivateKey) Public() *HybridPublicKey {
	if k == nil || len(k.Ed25519) != ed25519.PrivateKeySize || !validMLDSAPriv(k.MLDSA) {
		return nil
	}
	return &HybridPublicKey{
		Ed25519: append(ed25519.PublicKey(nil), k.Ed25519.Public().(ed25519.PublicKey)...),
		MLDSA:   k.MLDSA.PublicKey(),
	}
}

// Zero overwrites the Ed25519 key and drops the ML-DSA key. The expanded
// key material inside mldsa.PrivateKey cannot be overwritten through its
// API; it stays in memory until collected (D04).
func (k *HybridPrivateKey) Zero() {
	if k == nil {
		return
	}
	Wipe(k.Ed25519)
	k.MLDSA = nil
}

// NewHybridPublicKey builds a hybrid public key from the encodings of
// its two parts, as they stand in the fields of a record: 32 bytes
// Ed25519 and 1952 bytes ML-DSA-65.
func NewHybridPublicKey(ed, ml []byte) (*HybridPublicKey, error) {
	if len(ed) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: Ed25519 key has wrong length", ErrCert)
	}
	pk, err := newMLDSAPub(ml)
	if err != nil {
		return nil, err
	}
	return &HybridPublicKey{Ed25519: append(ed25519.PublicKey(nil), ed...), MLDSA: pk}, nil
}

func newMLDSAPub(b []byte) (*mldsa.PublicKey, error) {
	if len(b) != MLDSAPublicKeySize {
		return nil, fmt.Errorf("%w: ML-DSA-65 key has wrong length", ErrCert)
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), b)
	if err != nil {
		return nil, fmt.Errorf("%w: ML-DSA-65 key: %v", ErrCert, err)
	}
	return pk, nil
}

// Equal reports whether p and o are the same hybrid key (both parts).
func (p *HybridPublicKey) Equal(o *HybridPublicKey) bool {
	if p == nil || o == nil || !validMLDSAPub(p.MLDSA) || !validMLDSAPub(o.MLDSA) {
		return false
	}
	return p.Ed25519.Equal(o.Ed25519) && p.MLDSA.Equal(o.MLDSA)
}

// SignHybrid returns the hybrid signature of body under domain. The
// ML-DSA part is always signed with SignDeterministic, so signing the
// same body again gives the same bytes.
func SignHybrid(priv *HybridPrivateKey, domain string, body []byte) ([]byte, error) {
	if priv == nil || len(priv.Ed25519) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: Ed25519 private key has wrong length", ErrSignature)
	}
	if !validMLDSAPriv(priv.MLDSA) {
		return nil, fmt.Errorf("%w: not an ML-DSA-65 private key", ErrSignature)
	}
	msg, err := hybridMessage(domain, body)
	if err != nil {
		return nil, err
	}
	ml, err := priv.MLDSA.SignDeterministic(msg, &mldsa.Options{Context: HybridContext})
	if err != nil {
		return nil, fmt.Errorf("%w: ML-DSA-65: %v", ErrSignature, err)
	}
	if len(ml) != MLDSASignatureSize {
		return nil, fmt.Errorf("%w: ML-DSA-65 signature has wrong length", ErrSignature)
	}
	sig := make([]byte, 0, HybridSignatureSize)
	sig = append(sig, ed25519.Sign(priv.Ed25519, msg)...)
	return append(sig, ml...), nil
}

// VerifyHybrid reports whether sig is a valid hybrid signature of body
// under domain: exactly HybridSignatureSize bytes, the Ed25519 part and
// the ML-DSA-65 part (context HybridContext) both valid over M'. Invalid
// keys, domains or lengths never verify.
func VerifyHybrid(pub *HybridPublicKey, domain string, body, sig []byte) bool {
	if pub == nil || len(pub.Ed25519) != ed25519.PublicKeySize || !validMLDSAPub(pub.MLDSA) {
		return false
	}
	if len(sig) != HybridSignatureSize {
		return false
	}
	msg, err := hybridMessage(domain, body)
	if err != nil {
		return false
	}
	edOK := ed25519.Verify(pub.Ed25519, msg, sig[:ed25519.SignatureSize])
	mlErr := mldsa.Verify(pub.MLDSA, msg, sig[ed25519.SignatureSize:], &mldsa.Options{Context: HybridContext})
	return edOK && mlErr == nil
}

// SignerKey is the public key of a signer in its form: Ed25519 alone
// (MLDSA nil) or hybrid (both). The caller takes it from data it has
// already verified (a pin, a certificate, user.rec), so the form of a
// signature follows from the signer and never from the length of the
// signature (3.5 rule 8). From a hybrid key only a hybrid SignerKey is
// built; dropping the ML-DSA part would downgrade the signer.
type SignerKey struct {
	Ed25519 ed25519.PublicKey
	MLDSA   *mldsa.PublicKey
}

// IsHybrid reports whether k is the key of a hybrid signer.
func (k SignerKey) IsHybrid() bool { return k.MLDSA != nil }

// SignatureSize is the size of a signature in the form of k.
func (k SignerKey) SignatureSize() int {
	if k.IsHybrid() {
		return HybridSignatureSize
	}
	return ed25519.SignatureSize
}

func (k SignerKey) hybrid() *HybridPublicKey {
	return &HybridPublicKey{Ed25519: k.Ed25519, MLDSA: k.MLDSA}
}

// VerifyAs verifies sig in the form of the signer k: a hybrid signer
// with VerifyHybrid, an Ed25519 signer with Verify. A signature of the
// other form never verifies.
func VerifyAs(k SignerKey, domain string, body, sig []byte) bool {
	if k.IsHybrid() {
		return VerifyHybrid(k.hybrid(), domain, body, sig)
	}
	return Verify(k.Ed25519, domain, body, sig)
}
