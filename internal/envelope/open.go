package envelope

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"fmt"

	"github.com/tim-riep/go-mail/internal/keys"
)

// RecipientKey is the private key the file key is unwrapped with. Type,
// ID and Gen select the recipient entry; an entry that does not match
// all three is never tried (3.2).
//
// The key has the form of the suite of the file: PrivateKey (X25519) for
// suite 1, HybridPrivateKey (MLKEM768-X25519) for suite 2, and the other
// field nil. A key of the other suite, or with both fields set, is
// rejected before any entry is tried (3.5 rule 2).
type RecipientKey struct {
	Type       RecipientType
	ID         [16]byte
	Gen        uint32
	PrivateKey *ecdh.PrivateKey // X25519, suite 1
	// HybridPrivateKey is the MLKEM768-X25519 key (HPKE KEM 0x647a) of
	// suite 2, for example from keys.UserRoot.UnwrapKeyHybrid. It is
	// used as it is; its Bytes are never read or overwritten here.
	HybridPrivateKey hpke.PrivateKey
}

// kemKey returns the HPKE private key of k for a file of suite s, or an
// error wrapping ErrNoRecipient (and ErrSuite if k has the form of
// another suite).
func (k *RecipientKey) kemKey(s Suite) (hpke.PrivateKey, error) {
	if !k.Type.valid() || k.Gen == 0 {
		return nil, fmt.Errorf("%w: invalid key", ErrNoRecipient)
	}
	switch s {
	case Suite1:
		if k.HybridPrivateKey != nil {
			return nil, fmt.Errorf("%w: %w: hybrid key for a file of suite 1", ErrNoRecipient, ErrSuite)
		}
		if k.PrivateKey == nil || k.PrivateKey.Curve() != ecdh.X25519() {
			return nil, fmt.Errorf("%w: invalid key", ErrNoRecipient)
		}
		sk, err := hpke.NewDHKEMPrivateKey(k.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnwrap, err)
		}
		return sk, nil
	case Suite2:
		if k.PrivateKey != nil {
			return nil, fmt.Errorf("%w: %w: X25519 key for a file of suite 2", ErrNoRecipient, ErrSuite)
		}
		if k.HybridPrivateKey == nil || k.HybridPrivateKey.KEM().ID() != hybridKEMID {
			return nil, fmt.Errorf("%w: invalid key", ErrNoRecipient)
		}
		return k.HybridPrivateKey, nil
	}
	return nil, fmt.Errorf("%w: suite %d", ErrSuite, s)
}

// signedBytes returns the signed structure of this file for signer ref
// and extra.
func (f *File) signedBytes(ref SignerRef, extra []byte) ([]byte, error) {
	return signedStructure(f.FileHash(), ref, extra)
}

// VerifySignature checks the Ed25519 trailer signature of a file of
// suite 1 with pub, the public key of the signer named in the trailer.
// extra must be the kind-specific fields the signer used, or nil. A file
// of suite 2 is rejected with ErrSuite: its signature is hybrid and is
// checked only with VerifyHybridSignature (3.5 rule 7; PLAN 17,
// "Umsetzung").
func (f *File) VerifySignature(pub ed25519.PublicKey, extra []byte) error {
	if f.Suite != Suite1 {
		return fmt.Errorf("%w: file of suite %d has no Ed25519 signature; use VerifyHybridSignature", ErrSuite, f.Suite)
	}
	signed, err := f.signedFor(extra)
	if err != nil {
		return err
	}
	if !keys.Verify(pub, f.Header.Kind.String(), signed, f.Trailer.Signature) {
		return ErrSignature
	}
	return nil
}

// VerifyHybridSignature checks the hybrid trailer signature (Ed25519 and
// ML-DSA-65, 3.7) of a file of suite 2 with pub, the hybrid public key of
// the signer named in the trailer. extra must be the kind-specific
// fields the signer used, or nil. A file of suite 1 is rejected with
// ErrSuite: the form of the signature follows from the suite, never from
// its length (3.5 rule 7).
func (f *File) VerifyHybridSignature(pub *keys.HybridPublicKey, extra []byte) error {
	if f.Suite != Suite2 {
		return fmt.Errorf("%w: file of suite %d has no hybrid signature; use VerifySignature", ErrSuite, f.Suite)
	}
	signed, err := f.signedFor(extra)
	if err != nil {
		return err
	}
	if !keys.VerifyHybrid(pub, f.Header.Kind.String(), signed, f.Trailer.Signature) {
		return ErrSignature
	}
	return nil
}

// signedFor checks that the file is signed and has a known kind and
// returns its signed structure for the signer in the trailer and extra.
func (f *File) signedFor(extra []byte) ([]byte, error) {
	if f.Trailer == nil {
		return nil, ErrUnsigned
	}
	if !f.Header.Kind.valid() {
		return nil, fmt.Errorf("%w: unknown kind %d", ErrHeader, f.Header.Kind)
	}
	return f.signedBytes(f.Trailer.Signer, extra)
}

// Decrypt unwraps the file key with key and decrypts all blocks. The
// plaintext is returned only after the last block authenticated with its
// end flag; on any failure nothing is returned. The key must have the
// form of the suite of the file (RecipientKey): an X25519 key never
// opens a file of suite 2, a hybrid key never one of suite 1.
func (f *File) Decrypt(key RecipientKey) ([]byte, error) {
	sk, err := key.kemKey(f.Suite)
	if err != nil {
		return nil, err
	}
	ref := recipientRef{key.Type, key.ID, key.Gen}
	var entry *RecipientEntry
	for i := range f.Recipients {
		e := &f.Recipients[i]
		if e.Type == ref.Type && e.ID == ref.ID && e.Gen == ref.Gen {
			entry = e
			break
		}
	}
	if entry == nil {
		return nil, ErrNoRecipient
	}
	// Parse has checked the length; the entries are exported, so the
	// check is repeated before the encapsulation is used.
	if len(entry.Enc) != f.Suite.encSize() {
		return nil, fmt.Errorf("%w: enc of %d bytes in a file of suite %d", ErrRecipients, len(entry.Enc), f.Suite)
	}

	// Unwrap the file key (3.2). Any HPKE failure, including a low-order
	// encapsulated key or X25519 part, rejects the file.
	recipient, err := hpke.NewRecipient(entry.Enc, sk, hpke.HKDFSHA256(), hpke.AES256GCM(), wrapInfo(ref))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnwrap, err)
	}
	fileKey, err := recipient.Open(aadHash(aadWrap, f.preamble, f.headerBytes), entry.WrappedKey)
	if err != nil {
		return nil, ErrUnwrap
	}
	defer wipe(fileKey)
	if len(fileKey) != FileKeySize {
		return nil, ErrUnwrap
	}

	// Decrypt the blocks (3.3) into a buffer that is released only when
	// every block has authenticated.
	aead, err := contentAEAD(fileKey, f.Header.NoncePrefix)
	if err != nil {
		return nil, err
	}
	aad := aadHash(aadBlock, f.preamble, f.headerBytes)
	size := 0
	for _, b := range f.blocks {
		size += len(b) - TagSize
	}
	out := make([]byte, 0, size)
	for i, b := range f.blocks {
		last := i == len(f.blocks)-1
		pt, err := aead.Open(out[len(out):], blockNonce(f.Header.NoncePrefix, uint32(i), last), b, aad)
		if err != nil {
			wipe(out[:cap(out)])
			return nil, fmt.Errorf("%w: block %d", ErrDecrypt, i)
		}
		out = out[:len(out)+len(pt)]
	}
	return out, nil
}

// OpenOptions configure Open.
type OpenOptions struct {
	// ExpectedSuite is the suite of the file's epoch. A file with another
	// suite is rejected (3.5, rule 2). It must be set.
	ExpectedSuite Suite
	// Key unwraps the file key.
	Key RecipientKey
	// ResolveSigner returns the public key for the signer named in the
	// trailer, or an error if the signer is unknown, revoked or not
	// covered by a certificate. It is required for signed files of suite
	// 1 and never used for suite 2.
	ResolveSigner func(SignerRef) (ed25519.PublicKey, error)
	// ResolveHybridSigner is the same for the hybrid signer of a signed
	// file of suite 2 (Ed25519 and ML-DSA-65). It is required for signed
	// files of suite 2 and never used for suite 1: the form of the
	// signature follows from the suite (3.5 rule 7).
	ResolveHybridSigner func(SignerRef) (*keys.HybridPublicKey, error)
	// AllowUnsigned accepts a file without trailer. Mail files are
	// unsigned; everything else carries a signature (section 7).
	AllowUnsigned bool
	// Extra are the kind-specific signed fields, as given to the signer.
	Extra []byte
}

// Open parses, checks the suite, verifies the signature according to the
// options, and decrypts. It returns the parsed file and the plaintext, or
// an error and nothing else.
func Open(data []byte, opts OpenOptions) (*File, []byte, error) {
	if opts.ExpectedSuite == 0 {
		return nil, nil, fmt.Errorf("%w: expected suite not set", ErrSuite)
	}
	f, err := Parse(data)
	if err != nil {
		return nil, nil, err
	}
	if f.Suite != opts.ExpectedSuite {
		return nil, nil, fmt.Errorf("%w: file has suite %d, epoch has %d", ErrSuite, f.Suite, opts.ExpectedSuite)
	}
	if f.Trailer == nil {
		if !opts.AllowUnsigned {
			return nil, nil, ErrUnsigned
		}
	} else if err := verifyOpen(f, &opts); err != nil {
		return nil, nil, err
	}
	pt, err := f.Decrypt(opts.Key)
	if err != nil {
		return nil, nil, err
	}
	return f, pt, nil
}

// verifyOpen verifies the trailer of f in the form of its suite with the
// resolver of that form.
func verifyOpen(f *File, opts *OpenOptions) error {
	switch f.Suite {
	case Suite1:
		if opts.ResolveSigner == nil {
			return ErrSignaturePolicy
		}
		pub, err := opts.ResolveSigner(f.Trailer.Signer)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrSigner, err)
		}
		return f.VerifySignature(pub, opts.Extra)
	case Suite2:
		if opts.ResolveHybridSigner == nil {
			return fmt.Errorf("%w: suite 2 needs ResolveHybridSigner", ErrSignaturePolicy)
		}
		pub, err := opts.ResolveHybridSigner(f.Trailer.Signer)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrSigner, err)
		}
		return f.VerifyHybridSignature(pub, opts.Extra)
	}
	return fmt.Errorf("%w: suite %d", ErrSuite, f.Suite)
}
