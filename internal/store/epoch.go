package store

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/tim-riep/go-mail/internal/envelope"
	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/rec"
)

// Reason is why an epoch began (2.4). The values are fixed: exactly the
// six reasons of the table in 2.4, in its order.
type Reason uint8

const (
	ReasonRegular           Reason = 1 // monthly supply, planned with lead time
	ReasonMemberAdded       Reason = 2 // a member was added or a delegation began
	ReasonMemberRemoved     Reason = 3 // a member was removed (2.5)
	ReasonDelegationEnded   Reason = 4 // a delegation ended (2.5)
	ReasonRecoveryChanged   Reason = 5 // recovery recipient set, changed or removed (K3)
	ReasonGenerationRevoked Reason = 6 // a member revoked a generation (device lost, 2.2)
)

func (r Reason) valid() bool { return r >= ReasonRegular && r <= ReasonGenerationRevoked }

// Immediate reports whether an epoch of this reason takes effect
// immediately (2.4): every reason except regular. member-added is "planned
// or immediate" in 2.4; M1 builds only the immediate form (QUESTIONS Q5).
// Only an immediate epoch may discard epochs of the supply.
func (r Reason) Immediate() bool { return r.valid() && r != ReasonRegular }

// ImmediateLead is how far before its begin an epoch with immediate
// effect is already used (2.4 lead time rules 2 and 3): the server uses it
// as soon as it sees it under the mailbox lock even if its begin is up to
// five minutes in the future by its clock, and the client accepts a mail
// for it whose receipt lies up to five minutes before its begin. Planned
// epochs have no such lead: they are used from their begin on. Server
// (ingest) and client share this one value.
const ImmediateLead = 5 * time.Minute

// MemberKind distinguishes users, the recovery recipient and delegates
// (2.4, 2.5).
type MemberKind uint8

const (
	MemberUser     MemberKind = 1
	MemberRecovery MemberKind = 2
	// MemberDelegate is a delegation (2.5): it gets the wraps of the
	// epochs of its period but never signs epochs (K2 rule 1).
	// TODO(Q6): kind 3 is the strictest reading of QUESTIONS Q6; no
	// command uses it until the question is decided.
	MemberDelegate MemberKind = 3
)

func (k MemberKind) valid() bool { return k >= MemberUser && k <= MemberDelegate }

// Member is one entry of the member list of an epoch: a user with the
// generation its keys are wrapped for, the recovery recipient or a
// delegate.
type Member struct {
	Kind MemberKind
	ID   ID
	Gen  uint32
}

// MemberSchema is one element of the member list.
var MemberSchema = rec.MustSchema("gomail/v1/rec/epoch-member",
	rec.Field{Num: 1, Name: "kind", Kind: rec.U8, Required: true},
	id16(2, "id", true),
	rec.Field{Num: 3, Name: "gen", Kind: rec.U32, Required: true},
)

// MaxDiscards bounds the list discards of one epoch.
const MaxDiscards = 1024

// DiscardSchema is one element of discards: the number of an epoch of
// the supply that an immediate epoch discards (2.4).
var DiscardSchema = rec.MustSchema("gomail/v1/rec/epoch-discard",
	rec.Field{Num: 1, Name: "number", Kind: rec.U32, Required: true},
)

// EpochSchema is mailboxes/<id>/epochs/<n>/epoch.rec (2.4): number,
// begin, reason, suite, public keys, members with generation, the epochs
// this one discards and the SHA-256 of the previous epoch.rec, signed by
// the identity of the creating member under the short name "epoch" (3.7).
// The mailbox ID and the signer are part of the record so that an epoch
// cannot be moved to another mailbox and the verifier knows the signing
// key (DECISIONS D49). discards precedes the signer fields; like every
// optional field it is present only when it is not empty, so each value
// has exactly one encoding.
//
// Version 1.5 (3.8): the public keys (fields 6 and 7) and the signature
// (field 13) depend on the suite (field 5). The schema bounds them by
// the largest length (1216 bytes MLKEM768-X25519, 3373 bytes hybrid
// signature); DecodeEpoch checks the exact length for the suite right
// after decoding, before any value is used: 32 and 64 bytes for suite 1,
// 1216 and 3373 bytes for suite 2. The form never follows from a length.
// Encodings of suite 1 are byte-identical to those of phase 0, because
// 3.6 writes every length.
var EpochSchema = rec.MustSchema("gomail/v1/rec/epoch",
	id16(1, "mailbox_id", true),
	rec.Field{Num: 2, Name: "number", Kind: rec.U32, Required: true},
	rec.Field{Num: 3, Name: "begin", Kind: rec.I64, Required: true},
	rec.Field{Num: 4, Name: "reason", Kind: rec.U8, Required: true},
	rec.Field{Num: 5, Name: "suite", Kind: rec.U8, Required: true},
	rec.Field{Num: 6, Name: "content_pub", Kind: rec.Bytes, MaxLen: keys.HybridKEMPublicKeySize, Required: true},
	rec.Field{Num: 7, Name: "meta_pub", Kind: rec.Bytes, MaxLen: keys.HybridKEMPublicKeySize, Required: true},
	rec.Field{Num: 8, Name: "members", Kind: rec.List, Elem: MemberSchema, MaxCount: MaxMembers, Required: true},
	rec.Field{Num: 9, Name: "discards", Kind: rec.List, Elem: DiscardSchema, MaxCount: MaxDiscards},
	bytes32(10, "prev_hash", false),
	id16(11, "signer_id", true),
	rec.Field{Num: 12, Name: "signer_gen", Kind: rec.U32, Required: true},
	rec.Field{Num: 13, Name: "sig", Kind: rec.Bytes, MaxLen: keys.HybridSignatureSize},
)

// Epoch is a decoded epoch.rec. The public keys stand in the fields of
// the suite: ContentPub and MetaPub (X25519) for suite 1,
// ContentHybridPub and MetaHybridPub (MLKEM768-X25519) for suite 2; the
// fields of the other suite are nil (2.4, 3.8). The signature has the
// form of the suite (3.5 rule 7): Ed25519 for suite 1, hybrid for
// suite 2.
type Epoch struct {
	MailboxID        ID
	Number           uint32
	Begin            int64 // milliseconds since 1970 UTC
	Reason           Reason
	Suite            envelope.Suite
	ContentPub       *ecdh.PublicKey // suite 1
	MetaPub          *ecdh.PublicKey // suite 1
	ContentHybridPub hpke.PublicKey  // suite 2
	MetaHybridPub    hpke.PublicKey  // suite 2
	Members          []Member
	Discards         []uint32 // epochs of the supply this one discards, ascending
	PrevHash         [32]byte // zero for epoch 1
	SignerID         ID
	SignerGen        uint32
	Signature        []byte
}

// suiteForm reports whether the signers of an epoch of suite s are
// hybrid (3.5 rule 7); ok is false for every suite other than 1 and 2
// (rule 1).
func suiteForm(s envelope.Suite) (hybrid, ok bool) {
	switch s {
	case envelope.Suite1:
		return false, true
	case envelope.Suite2:
		return true, true
	}
	return false, false
}

// epochKeySize is the length of fields 6 and 7 in suite s (3.8).
func epochKeySize(s envelope.Suite) int {
	if s == envelope.Suite2 {
		return keys.HybridKEMPublicKeySize
	}
	return 32
}

// hybrid reports whether e is an epoch of suite 2, whose signer is
// hybrid (3.5 rule 7).
func (e *Epoch) hybrid() bool { return e.Suite == envelope.Suite2 }

// checkKeys checks that the public keys stand in the fields of the
// suite and only there.
func (e *Epoch) checkKeys() error {
	switch e.Suite {
	case envelope.Suite1:
		if e.ContentHybridPub != nil || e.MetaHybridPub != nil {
			return fmt.Errorf("%w: hybrid key in an epoch of suite 1", ErrRecord)
		}
		if e.ContentPub == nil || e.MetaPub == nil || e.ContentPub.Curve() != ecdh.X25519() || e.MetaPub.Curve() != ecdh.X25519() {
			return fmt.Errorf("%w: missing public key", ErrRecord)
		}
	case envelope.Suite2:
		if e.ContentPub != nil || e.MetaPub != nil {
			return fmt.Errorf("%w: X25519 key in an epoch of suite 2", ErrRecord)
		}
		if !validHybridKEMPub(e.ContentHybridPub) || !validHybridKEMPub(e.MetaHybridPub) {
			return fmt.Errorf("%w: missing public key", ErrRecord)
		}
	default:
		return fmt.Errorf("%w: unknown suite %d", ErrRecord, e.Suite)
	}
	return nil
}

// contentBytes and metaBytes are fields 6 and 7 in the form of the
// suite; nil if the key of that form is missing (check rejects that).
func (e *Epoch) contentBytes() []byte { return e.keyBytes(e.ContentPub, e.ContentHybridPub) }

func (e *Epoch) metaBytes() []byte { return e.keyBytes(e.MetaPub, e.MetaHybridPub) }

func (e *Epoch) keyBytes(x *ecdh.PublicKey, h hpke.PublicKey) []byte {
	switch {
	case e.hybrid() && h != nil:
		return h.Bytes()
	case !e.hybrid() && x != nil:
		return x.Bytes()
	}
	return nil
}

func (e *Epoch) check() error {
	if err := e.checkKeys(); err != nil {
		return err
	}
	switch {
	case e.MailboxID.IsZero():
		return fmt.Errorf("%w: zero mailbox id", ErrRecord)
	case e.Number == 0:
		return fmt.Errorf("%w: epoch 0", ErrRecord)
	case !e.Reason.valid():
		return fmt.Errorf("%w: unknown reason %d", ErrRecord, e.Reason)
	case len(e.Members) == 0 || len(e.Members) > MaxMembers:
		return fmt.Errorf("%w: %d members", ErrRecord, len(e.Members))
	case e.SignerID.IsZero() || e.SignerGen == 0:
		return fmt.Errorf("%w: no signer", ErrRecord)
	case (e.Number == 1) != (e.PrevHash == [32]byte{}):
		return fmt.Errorf("%w: epoch 1 has no predecessor, every other epoch has one", ErrRecord)
	case len(e.Discards) > MaxDiscards:
		return fmt.Errorf("%w: %d discarded epochs", ErrRecord, len(e.Discards))
	case len(e.Discards) > 0 && !e.Reason.Immediate():
		// 2.4 rule 2: an epoch with planned effect discards nothing.
		return fmt.Errorf("%w: only an immediate epoch discards epochs", ErrRecord)
	}
	for i, n := range e.Discards {
		if n == 0 || n >= e.Number || i > 0 && n <= e.Discards[i-1] {
			return fmt.Errorf("%w: discards must be strictly ascending numbers of earlier epochs", ErrRecord)
		}
	}
	// An ID occurs once in the member list, whatever its kind.
	seen := make(map[ID]bool, len(e.Members))
	recovery := 0
	for _, m := range e.Members {
		if !m.Kind.valid() || m.ID.IsZero() || m.Gen == 0 {
			return fmt.Errorf("%w: invalid member", ErrRecord)
		}
		if seen[m.ID] {
			return fmt.Errorf("%w: duplicate member", ErrRecord)
		}
		seen[m.ID] = true
		if m.Kind == MemberRecovery {
			recovery++
		}
	}
	if recovery > 1 {
		return fmt.Errorf("%w: more than one recovery recipient", ErrRecord)
	}
	// The signer is a user member of the epoch it signs, with exactly the
	// generation it signs with (K2 rule 1, HANDOFF C7). A recovery
	// recipient or a delegate never signs an epoch.
	if m, ok := e.Member(e.SignerID); !ok || m.Gen != e.SignerGen {
		return fmt.Errorf("%w: signer is not a user member of generation %d", ErrRecord, e.SignerGen)
	}
	return nil
}

func (e *Epoch) record(withSig bool) *rec.Record {
	members := make([]*rec.Record, 0, len(e.Members))
	for _, m := range e.Members {
		members = append(members, rec.New(MemberSchema).SetU8(1, uint8(m.Kind)).SetBytes(2, m.ID[:]).SetU32(3, m.Gen))
	}
	r := rec.New(EpochSchema).
		SetBytes(1, e.MailboxID[:]).
		SetU32(2, e.Number).
		SetI64(3, e.Begin).
		SetU8(4, uint8(e.Reason)).
		SetU8(5, uint8(e.Suite)).
		SetBytes(6, e.contentBytes()).
		SetBytes(7, e.metaBytes()).
		SetList(8, members)
	if len(e.Discards) > 0 {
		list := make([]*rec.Record, 0, len(e.Discards))
		for _, n := range e.Discards {
			list = append(list, rec.New(DiscardSchema).SetU32(1, n))
		}
		r.SetList(9, list)
	}
	if e.Number > 1 {
		r.SetBytes(10, e.PrevHash[:])
	}
	r.SetBytes(11, e.SignerID[:]).SetU32(12, e.SignerGen)
	if withSig {
		r.SetBytes(13, e.Signature)
	}
	return r
}

// Sign signs an epoch of suite 1 with the Ed25519 identity key of the
// signer named in it. An epoch of suite 2 is signed only in hybrid form
// (SignHybrid, 3.5 rule 7); Sign rejects it (keys.ErrForm).
func (e *Epoch) Sign(identity ed25519.PrivateKey) error {
	if err := e.check(); err != nil {
		return err
	}
	if e.hybrid() {
		return fmt.Errorf("%w: epoch %d of suite 2 is signed in hybrid form (SignHybrid)", keys.ErrForm, e.Number)
	}
	tbs, err := e.record(false).Encode()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRecord, err)
	}
	sig, err := keys.Sign(identity, keys.DomainEpoch, tbs)
	if err != nil {
		return err
	}
	e.Signature = sig
	return nil
}

// SignHybrid signs an epoch of suite 2 with the hybrid identity key of
// the signer named in it (3.7). An epoch of suite 1 is rejected
// (keys.ErrForm).
func (e *Epoch) SignHybrid(identity *keys.HybridPrivateKey) error {
	if err := e.check(); err != nil {
		return err
	}
	if !e.hybrid() {
		return fmt.Errorf("%w: epoch %d of suite %d is signed with Ed25519 (Sign)", keys.ErrForm, e.Number, e.Suite)
	}
	tbs, err := e.record(false).Encode()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRecord, err)
	}
	sig, err := keys.SignHybrid(identity, keys.DomainEpoch, tbs)
	if err != nil {
		return err
	}
	e.Signature = sig
	return nil
}

// sigSize is the length of the signature in the form of the suite of e
// (3.5 rule 7); 0 for an unknown suite.
func (e *Epoch) sigSize() int {
	hybrid, ok := suiteForm(e.Suite)
	switch {
	case !ok:
		return 0
	case hybrid:
		return keys.HybridSignatureSize
	}
	return ed25519.SignatureSize
}

// Encode returns the canonical encoding of a signed epoch.
func (e *Epoch) Encode() ([]byte, error) {
	if err := e.check(); err != nil {
		return nil, err
	}
	if len(e.Signature) != e.sigSize() {
		return nil, fmt.Errorf("%w: epoch is not signed in the form of its suite", ErrRecord)
	}
	return e.record(true).Encode()
}

// VerifySignature checks the Ed25519 signature of an epoch of suite 1
// with the identity key of the signer (SignerID, SignerGen); finding that
// key is the caller's task. It sees only an Ed25519 key, so it rejects
// every epoch of another suite (keys.ErrForm, PLAN 17 "Umsetzung"): an
// epoch of suite 2 is signed by a hybrid signer and is checked only with
// VerifySignatureBy.
func (e *Epoch) VerifySignature(pub ed25519.PublicKey) error {
	if e.Suite != envelope.Suite1 {
		return fmt.Errorf("%w: epoch %d of suite %d (use VerifySignatureBy)", keys.ErrForm, e.Number, e.Suite)
	}
	tbs, err := e.record(false).Encode()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRecord, err)
	}
	if !keys.Verify(pub, keys.DomainEpoch, tbs, e.Signature) {
		return fmt.Errorf("%w: epoch %d", keys.ErrSignature, e.Number)
	}
	return nil
}

// VerifySignatureBy checks the signature of e with signer, the identity
// key of the signer (SignerID, SignerGen) in its form, taken by the
// caller from the verified user.rec. The suite of e and the form of the
// signer must agree (3.5 rules 7 and 8): suite 1 only with an Ed25519
// signer, suite 2 only with a hybrid one, else keys.ErrForm before any
// signature is checked. The expected form of the signature follows from
// both, never from its length. Binding the suite to the form of the pin
// and of the members (rules 5, 6 and 9) is the task of the log (P3b) and
// of the client.
func (e *Epoch) VerifySignatureBy(signer keys.SignerKey) error {
	if err := e.checkKeys(); err != nil {
		return err
	}
	hybrid, _ := suiteForm(e.Suite)
	if hybrid != signer.IsHybrid() {
		return fmt.Errorf("%w: epoch %d of suite %d under %s signer", keys.ErrForm, e.Number, e.Suite, formName(signer.IsHybrid()))
	}
	if len(e.Signature) != signer.SignatureSize() {
		return fmt.Errorf("%w: epoch %d: signature not in the form of suite %d", keys.ErrForm, e.Number, e.Suite)
	}
	tbs, err := e.record(false).Encode()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRecord, err)
	}
	if !keys.VerifyAs(signer, keys.DomainEpoch, tbs, e.Signature) {
		return fmt.Errorf("%w: epoch %d", keys.ErrSignature, e.Number)
	}
	return nil
}

// DecodeEpoch decodes epoch.rec in either suite. Directly after decoding
// it checks the lengths of fields 6, 7 and 13 against the suite in
// field 5 (3.8): 32, 32 and 64 bytes for suite 1, 1216, 1216 and 3373
// bytes for suite 2; any other suite is rejected (3.5 rule 1). The
// signature must be verified separately (VerifySignature for suite 1,
// VerifySignatureBy for both). Whether an epoch of suite 2 is admitted
// (rule 9) is decided by the log, not here.
func DecodeEpoch(data []byte) (*Epoch, error) {
	r, err := rec.Decode(EpochSchema, data)
	if err != nil {
		return nil, err
	}
	if !r.Has(13) {
		return nil, fmt.Errorf("%w: epoch is not signed", ErrRecord)
	}
	e := &Epoch{
		MailboxID: idFromBytes(r.Bytes(1)),
		Number:    r.U32(2),
		Begin:     r.I64(3),
		Reason:    Reason(r.U8(4)),
		Suite:     envelope.Suite(r.U8(5)),
		SignerID:  idFromBytes(r.Bytes(11)),
		SignerGen: r.U32(12),
		Signature: r.Bytes(13),
	}
	if _, ok := suiteForm(e.Suite); !ok {
		return nil, fmt.Errorf("%w: unknown suite %d", ErrRecord, e.Suite)
	}
	content, meta := r.Bytes(6), r.Bytes(7)
	if n := epochKeySize(e.Suite); len(content) != n || len(meta) != n {
		return nil, fmt.Errorf("%w: public keys of suite %d have %d bytes", ErrRecord, e.Suite, n)
	}
	if len(e.Signature) != e.sigSize() {
		return nil, fmt.Errorf("%w: signature not in the form of suite %d", ErrRecord, e.Suite)
	}
	if e.hybrid() {
		if e.ContentHybridPub, err = newHybridKEMPub(content); err != nil {
			return nil, fmt.Errorf("%w: content key: %v", ErrRecord, err)
		}
		if e.MetaHybridPub, err = newHybridKEMPub(meta); err != nil {
			return nil, fmt.Errorf("%w: meta key: %v", ErrRecord, err)
		}
	} else {
		if e.ContentPub, err = ecdh.X25519().NewPublicKey(content); err != nil {
			return nil, fmt.Errorf("%w: content key: %v", ErrRecord, err)
		}
		if e.MetaPub, err = ecdh.X25519().NewPublicKey(meta); err != nil {
			return nil, fmt.Errorf("%w: meta key: %v", ErrRecord, err)
		}
	}
	if r.Has(9) {
		// An empty list is never encoded (canonical form).
		list := r.List(9)
		if len(list) == 0 {
			return nil, fmt.Errorf("%w: empty discards", ErrRecord)
		}
		e.Discards = make([]uint32, 0, len(list))
		for _, d := range list {
			e.Discards = append(e.Discards, d.U32(1))
		}
	}
	if r.Has(10) {
		copy(e.PrevHash[:], r.Bytes(10))
		if e.PrevHash == [32]byte{} {
			return nil, fmt.Errorf("%w: zero previous hash", ErrRecord)
		}
	}
	for _, m := range r.List(8) {
		e.Members = append(e.Members, Member{Kind: MemberKind(m.U8(1)), ID: idFromBytes(m.Bytes(2)), Gen: m.U32(3)})
	}
	if err := e.check(); err != nil {
		return nil, err
	}
	return e, nil
}

// Member returns the user member id, if any. Recovery recipients and
// delegates are not user members.
func (e *Epoch) Member(id ID) (Member, bool) {
	for _, m := range e.Members {
		if m.Kind == MemberUser && m.ID == id {
			return m, true
		}
	}
	return Member{}, false
}

// EpochHash is the SHA-256 of an encoded epoch.rec, the link of the chain.
func EpochHash(data []byte) [32]byte { return sha256.Sum256(data) }
