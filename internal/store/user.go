package store

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/rec"
)

// UserSchema is users/<user-id>/user.rec (2.2): the user ID, the public
// root key, the generation certificates 1..n (each signed by the root)
// and the signature of the root under the short name "user" (3.7, S16)
// over the record without field 4. The signature binds the user ID to the
// root key and to the list of generations.
//
// Version 1.5 (2.2 "Hybride Benutzer", 3.8): field 5 root_mldsa_pub, the
// ML-DSA-65 root (1952 bytes), makes the user hybrid. A hybrid user has
// only hybrid generations (fields 7 and 8 of user-gen, hybrid
// signature), at most MaxHybridGenerations of them, and signs user.rec
// in hybrid form; a user without field 5 has no hybrid generation and
// signs with Ed25519. A generation of the other form makes the whole
// record invalid. Field 4 is bounded by the hybrid length in the schema;
// the exact length follows from field 5, never from the length itself.
var UserSchema = rec.MustSchema("gomail/v1/rec/user",
	id16(1, "user_id", true),
	rec.Field{Num: 2, Name: "root_pub", Kind: rec.Bytes, Size: ed25519.PublicKeySize, Required: true},
	rec.Field{Num: 3, Name: "generations", Kind: rec.List, Elem: keys.GenerationCertSchema, MaxCount: MaxGenerations, Required: true},
	sigField(4),
	rec.Field{Num: 5, Name: "root_mldsa_pub", Kind: rec.Bytes, Size: keys.MLDSAPublicKeySize},
)

// MaxHybridGenerations bounds the generations of a hybrid user (3.8,
// E10 (a)): with them user.rec stays below MaxUserFile (512 KiB). The
// bound of a user without field 5 stays MaxGenerations.
const MaxHybridGenerations = 64

// ErrHybridGenerations reports a hybrid user.rec with more than
// MaxHybridGenerations generations (3.8). It always comes with
// ErrRecord; ReplaceUser returns it before it reads or writes anything.
var ErrHybridGenerations = errors.New("store: a hybrid user has at most 64 generations")

// User is a decoded and verified user.rec.
type User struct {
	ID          ID
	RootPub     ed25519.PublicKey
	Generations []*keys.GenerationCert // generations 1..n in order
	Signature   []byte                 // by the root under "user"
	// RootMLDSAPub is the ML-DSA-65 root of a hybrid user (field 5), nil
	// for a user that is not hybrid. It never changes (2.2).
	RootMLDSAPub *mldsa.PublicKey
}

// IsHybrid reports whether u is a hybrid user: its record carries
// field 5 (2.2, 3.8).
func (u *User) IsHybrid() bool { return u != nil && u.RootMLDSAPub != nil }

// RootKey returns the root key of u in its form: hybrid with field 5,
// Ed25519 alone without it. The form of every signature of the root
// follows from it (3.5 rule 8).
func (u *User) RootKey() keys.SignerKey {
	if u.IsHybrid() {
		return keys.SignerKey{Ed25519: u.RootPub, MLDSA: u.RootMLDSAPub}
	}
	return keys.SignerKey{Ed25519: u.RootPub}
}

// sigSize is the length of the signature in the form of u.
func (u *User) sigSize() int { return u.RootKey().SignatureSize() }

// check checks the structure and the generation chain in the form of
// field 5 (Rev-50e-1 H1): a hybrid user with keys.VerifyGenerationChainBy
// and its hybrid root, so that every generation must be hybrid; a user
// without field 5 with keys.VerifyGenerationChain as before, which
// rejects every hybrid generation (keys.ErrForm). The errors of keys are
// passed on together with ErrRecord (Rev-57-1 N3).
func (u *User) check() error {
	if u.ID.IsZero() {
		return fmt.Errorf("%w: zero user id", ErrRecord)
	}
	if len(u.RootPub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: root key length", ErrRecord)
	}
	if u.IsHybrid() {
		if !validMLDSAPub(u.RootMLDSAPub) {
			return fmt.Errorf("%w: root_mldsa_pub is not an ML-DSA-65 key", ErrRecord)
		}
		if len(u.Generations) > MaxHybridGenerations {
			return fmt.Errorf("%w: %w: %d generations", ErrRecord, ErrHybridGenerations, len(u.Generations))
		}
		if err := keys.VerifyGenerationChainBy(u.RootKey(), u.Generations); err != nil {
			return fmt.Errorf("%w: %w", ErrRecord, err)
		}
		return nil
	}
	if err := keys.VerifyGenerationChain(u.RootPub, u.Generations); err != nil {
		return fmt.Errorf("%w: %w", ErrRecord, err)
	}
	return nil
}

func (u *User) record(withSig bool) (*rec.Record, error) {
	list := make([]*rec.Record, 0, len(u.Generations))
	for _, g := range u.Generations {
		b, err := g.Encode()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRecord, err)
		}
		r, err := rec.Decode(keys.GenerationCertSchema, b)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRecord, err)
		}
		list = append(list, r)
	}
	r := rec.New(UserSchema).SetBytes(1, u.ID[:]).SetBytes(2, u.RootPub).SetList(3, list)
	if withSig {
		r.SetBytes(4, u.Signature)
	}
	if u.RootMLDSAPub != nil {
		r.SetBytes(5, u.RootMLDSAPub.Bytes())
	}
	return r, nil
}

func (u *User) tbs() ([]byte, error) {
	r, err := u.record(false)
	if err != nil {
		return nil, err
	}
	return r.Encode()
}

// Sign signs the record of a user without field 5 with the Ed25519 root
// key; root must belong to RootPub. A hybrid user signs only in hybrid
// form (SignHybrid); Sign rejects it (keys.ErrForm).
func (u *User) Sign(root ed25519.PrivateKey) error {
	if u.IsHybrid() {
		return fmt.Errorf("%w: user.rec of a hybrid user is signed in hybrid form (SignHybrid)", keys.ErrForm)
	}
	if err := u.check(); err != nil {
		return err
	}
	if len(root) != ed25519.PrivateKeySize || !u.RootPub.Equal(root.Public()) {
		return fmt.Errorf("%w: not the root key of the user", ErrRecord)
	}
	tbs, err := u.tbs()
	if err != nil {
		return err
	}
	sig, err := keys.Sign(root, keys.DomainUser, tbs)
	if err != nil {
		return err
	}
	u.Signature = sig
	return nil
}

// SignHybrid signs the record of a hybrid user with its hybrid root key;
// root must belong to RootPub and RootMLDSAPub. A user without field 5 is
// rejected (keys.ErrForm).
func (u *User) SignHybrid(root *keys.HybridPrivateKey) error {
	if !u.IsHybrid() {
		return fmt.Errorf("%w: user.rec without root_mldsa_pub is signed with Ed25519 (Sign)", keys.ErrForm)
	}
	if err := u.check(); err != nil {
		return err
	}
	pub := root.Public()
	if pub == nil || !pub.Equal(&keys.HybridPublicKey{Ed25519: u.RootPub, MLDSA: u.RootMLDSAPub}) {
		return fmt.Errorf("%w: not the root key of the user", ErrRecord)
	}
	tbs, err := u.tbs()
	if err != nil {
		return err
	}
	sig, err := keys.SignHybrid(root, keys.DomainUser, tbs)
	if err != nil {
		return err
	}
	u.Signature = sig
	return nil
}

// Verify checks the generation chain and the Ed25519 signature against
// the root key in the record. It verifies only the Ed25519 form and
// rejects a hybrid user.rec (keys.ErrForm, PLAN 17 "Umsetzung"); a
// hybrid record is checked with VerifyHybrid.
func (u *User) Verify() error {
	if u.IsHybrid() {
		return fmt.Errorf("%w: user.rec of %s is hybrid (use VerifyHybrid)", keys.ErrForm, u.ID)
	}
	if err := u.check(); err != nil {
		return err
	}
	tbs, err := u.tbs()
	if err != nil {
		return err
	}
	if !keys.Verify(u.RootPub, keys.DomainUser, tbs, u.Signature) {
		return fmt.Errorf("%w: user.rec of %s", keys.ErrSignature, u.ID)
	}
	return nil
}

// VerifyHybrid checks a hybrid user.rec: field 5, at most
// MaxHybridGenerations generations, every generation hybrid and
// verified by the hybrid root, and the hybrid signature of the root
// under "user" (3.7). A user.rec without field 5 is rejected
// (keys.ErrForm; use Verify).
func (u *User) VerifyHybrid() error {
	if !u.IsHybrid() {
		return fmt.Errorf("%w: user.rec of %s is not hybrid (use Verify)", keys.ErrForm, u.ID)
	}
	if err := u.check(); err != nil {
		return err
	}
	tbs, err := u.tbs()
	if err != nil {
		return err
	}
	if !keys.VerifyHybrid(&keys.HybridPublicKey{Ed25519: u.RootPub, MLDSA: u.RootMLDSAPub}, keys.DomainUser, tbs, u.Signature) {
		return fmt.Errorf("%w: user.rec of %s", keys.ErrSignature, u.ID)
	}
	return nil
}

// verify checks u in the form of field 5: VerifyHybrid for a hybrid
// user, Verify otherwise (Rev-50e-1 H1).
func (u *User) verify() error {
	if u.IsHybrid() {
		return u.VerifyHybrid()
	}
	return u.Verify()
}

// Encode returns the canonical encoding of a signed user record after
// checking the chain and the signature in the form of field 5.
func (u *User) Encode() ([]byte, error) {
	if len(u.Signature) != u.sigSize() {
		return nil, fmt.Errorf("%w: user.rec is not signed in the form of its root", ErrRecord)
	}
	if err := u.verify(); err != nil {
		return nil, err
	}
	r, err := u.record(true)
	if err != nil {
		return nil, err
	}
	return r.Encode()
}

// DecodeUser decodes user.rec and verifies the generation chain and the
// signature against the root key in it, in the form of field 5 (fail
// closed: an unsigned record is rejected). For a hybrid user the number
// of generations is bounded by MaxHybridGenerations before any
// generation is decoded (3.8), and the signature must have the hybrid
// length. Whether the log admits a hybrid user (3.5 rule 9, binding of
// field 5) is decided by the log, not here.
func DecodeUser(data []byte) (*User, error) {
	r, err := rec.Decode(UserSchema, data)
	if err != nil {
		return nil, err
	}
	if !r.Has(4) {
		return nil, fmt.Errorf("%w: user.rec is not signed", ErrRecord)
	}
	u := &User{ID: idFromBytes(r.Bytes(1)), RootPub: ed25519.PublicKey(r.Bytes(2)), Signature: r.Bytes(4)}
	list := r.List(3)
	if r.Has(5) {
		if len(list) > MaxHybridGenerations {
			return nil, fmt.Errorf("%w: %w: %d generations", ErrRecord, ErrHybridGenerations, len(list))
		}
		if u.RootMLDSAPub, err = mldsa.NewPublicKey(mldsa.MLDSA65(), r.Bytes(5)); err != nil {
			return nil, fmt.Errorf("%w: root_mldsa_pub: %v", ErrRecord, err)
		}
	}
	if len(u.Signature) != u.sigSize() {
		return nil, fmt.Errorf("%w: signature not in the form of the root", ErrRecord)
	}
	for _, e := range list {
		b, err := e.Encode()
		if err != nil {
			return nil, err
		}
		c, err := keys.DecodeGenerationCert(b)
		if err != nil {
			return nil, err
		}
		u.Generations = append(u.Generations, c)
	}
	if err := u.verify(); err != nil {
		return nil, err
	}
	return u, nil
}

// Current returns the newest generation; all older ones are revoked by
// their successors (2.2).
func (u *User) Current() *keys.GenerationCert { return u.Generations[len(u.Generations)-1] }

// Generation returns generation gen or nil.
func (u *User) Generation(gen uint32) *keys.GenerationCert {
	if gen == 0 || uint64(gen) > uint64(len(u.Generations)) {
		return nil
	}
	return u.Generations[gen-1]
}

// ReplaceUser replaces users/<id>/user.rec by u when u extends the stored
// record by exactly one generation (device lost, 2.2 rule 2): the stored
// record must decode, name the same user and root key (for a hybrid user
// also the same field 5, which never changes, 2.2) and hold exactly
// the generations 1..g of u, byte for byte, and u the generations 1..g+1,
// signed by the root. A hybrid u with more than MaxHybridGenerations
// generations is ErrHybridGenerations (with ErrRecord) before anything is
// read or written. A stored record that already equals u is left as it
// is (a resumed device lost). Anything else is ErrExists and nothing is
// written; a missing record is ErrNotFound. The check and the atomic
// replacement run under the lock users/<id>/lock (9.1). It returns the
// encoding of u.
func (s *Store) ReplaceUser(u *User) ([]byte, error) {
	data, err := u.Encode()
	if err != nil {
		return nil, err
	}
	p := s.UserFile(u.ID)
	if _, err := os.Lstat(filepath.Dir(p)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: user %s", ErrNotFound, u.ID)
		}
		return nil, err
	}
	unlock, err := lockFile(filepath.Join(filepath.Dir(p), "lock"))
	if err != nil {
		return nil, err
	}
	defer unlock()
	old, oldData, err := s.ReadUser(u.ID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: stored user.rec of %s: %v", ErrExists, u.ID, err)
	}
	if bytes.Equal(oldData, data) {
		return data, nil
	}
	if !old.RootPub.Equal(u.RootPub) || !sameRootMLDSA(old.RootMLDSAPub, u.RootMLDSAPub) || len(u.Generations) != len(old.Generations)+1 {
		return nil, fmt.Errorf("%w: user.rec of %s is not extended by exactly one generation", ErrExists, u.ID)
	}
	for i, g := range old.Generations {
		a, err := g.Encode()
		if err != nil {
			return nil, err
		}
		b, err := u.Generations[i].Encode()
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(a, b) {
			return nil, fmt.Errorf("%w: user.rec of %s differs in generation %d", ErrExists, u.ID, g.Gen)
		}
	}
	if err := WriteFileAtomic(p, data); err != nil {
		return nil, err
	}
	return data, nil
}

// sameRootMLDSA reports whether a and b are the same field 5: both
// absent or the same ML-DSA-65 key.
func sameRootMLDSA(a, b *mldsa.PublicKey) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(b)
}
