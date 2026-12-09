package store

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/tim-riep/go-mail/internal/envelope"
	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/rec"
)

// ErrRecord reports a record that is structurally valid canonical
// encoding but violates a rule of its type.
var ErrRecord = errors.New("store: invalid record")

// Limits of the records defined here (DECISIONS D48).
const (
	MaxGenerations = 1024 // generations in user.rec
	MaxMembers     = 64   // members of one epoch
	MaxRecipients  = 100  // envelope recipients in metadata (5.1)
	MaxAddressLen  = 320  // one address
	MaxTextLen     = 4096 // one header value in metadata
	MaxBatch       = 100  // entries of one pending batch (5.4)
	MaxTerms       = 256  // terms of one mail
	MaxTermLen     = 1024 // one term
	MaxJournal     = 3 * MaxRecipients
	MaxPathLen     = 512
)

func id16(n uint8, name string, required bool) rec.Field {
	return rec.Field{Num: n, Name: name, Kind: rec.Bytes, Size: 16, Required: required}
}

func bytes32(n uint8, name string, required bool) rec.Field {
	return rec.Field{Num: n, Name: name, Kind: rec.Bytes, Size: 32, Required: required}
}

// sigField is a signature field of version 1.5 (3.8): Ed25519 (64 bytes)
// or hybrid (3373 bytes, 3.7), bounded in the schema by the larger
// length. Which length is right follows from the signer or the suite,
// never from the length itself; the decoders below only reject a length
// that is neither (checkSigLen).
func sigField(n uint8) rec.Field {
	return rec.Field{Num: n, Name: "sig", Kind: rec.Bytes, MaxLen: keys.HybridSignatureSize}
}

// checkSigLen rejects a signature that has neither the Ed25519 nor the
// hybrid length. It decides no form: the verifier checks the exact
// length of the form it expects (VerifyBy).
func checkSigLen(sig []byte, what string) error {
	if len(sig) != ed25519.SignatureSize && len(sig) != keys.HybridSignatureSize {
		return fmt.Errorf("%w: %s is not signed", ErrRecord, what)
	}
	return nil
}

// checkSignerForm checks that sig has the length of the form of signer
// (3.5 rule 8) before the signature is verified.
func checkSignerForm(sig []byte, signer keys.SignerKey, what string) error {
	if len(sig) != signer.SignatureSize() {
		return fmt.Errorf("%w: %s: signature not in the form of %s signer", keys.ErrForm, what, formName(signer.IsHybrid()))
	}
	return nil
}

// formName names the form of a signer for messages.
func formName(hybrid bool) string {
	if hybrid {
		return "a hybrid"
	}
	return "an Ed25519"
}

// validHybridKEMPub reports whether pk is an MLKEM768-X25519 public key
// (HPKE KEM 0x647a, 1216 bytes).
func validHybridKEMPub(pk hpke.PublicKey) bool {
	return pk != nil && pk.KEM().ID() == keys.HybridKEMID && len(pk.Bytes()) == keys.HybridKEMPublicKeySize
}

// newHybridKEMPub parses an MLKEM768-X25519 public key of exactly 1216
// bytes.
func newHybridKEMPub(b []byte) (hpke.PublicKey, error) {
	if len(b) != keys.HybridKEMPublicKeySize {
		return nil, fmt.Errorf("MLKEM768-X25519 key has %d bytes", len(b))
	}
	return hpke.MLKEM768X25519().NewPublicKey(b)
}

// sameHybridKEMPub reports whether a and b are the same MLKEM768-X25519
// public key.
func sameHybridKEMPub(a, b hpke.PublicKey) bool {
	return validHybridKEMPub(a) && validHybridKEMPub(b) && bytes.Equal(a.Bytes(), b.Bytes())
}

// validMLDSAPub reports whether pk is an ML-DSA-65 public key.
func validMLDSAPub(pk *mldsa.PublicKey) bool {
	return pk != nil && len(pk.Bytes()) == keys.MLDSAPublicKeySize && pk.Parameters() == mldsa.MLDSA65()
}

// ------------------------------------------------------- wrap (epoch keys)

// EpochKeysSchema is the plaintext of members/<user-id>.wrap (2.4): the
// three private epoch keys, bound to mailbox and epoch.
var EpochKeysSchema = rec.MustSchema("gomail/v1/rec/epoch-keys",
	id16(1, "mailbox_id", true),
	rec.Field{Num: 2, Name: "epoch", Kind: rec.U32, Required: true},
	bytes32(3, "content", true),
	bytes32(4, "meta", true),
	bytes32(5, "index", true),
)

// EpochKeys are the private keys of one epoch, in the fields of its
// suite (2.4, 3.8): Content and Meta (X25519) for suite 1, ContentHybrid
// and MetaHybrid (MLKEM768-X25519, from their 32-byte seeds) for suite 2;
// the fields of the other suite are nil. The record is the same for both
// suites, three values of 32 bytes; DecodeEpochKeys reads them in the
// suite of the epoch, and Matches binds that reading to the public keys
// in epoch.rec.
type EpochKeys struct {
	MailboxID     ID
	Epoch         uint32
	Content       *ecdh.PrivateKey // suite 1
	Meta          *ecdh.PrivateKey // suite 1
	ContentHybrid hpke.PrivateKey  // suite 2
	MetaHybrid    hpke.PrivateKey  // suite 2
	Index         [32]byte
}

// suite returns the suite whose fields k uses; 0 if the fields are
// incomplete or of both suites.
func (k *EpochKeys) suite() envelope.Suite {
	x := k.Content != nil && k.Meta != nil
	h := k.ContentHybrid != nil && k.MetaHybrid != nil
	none := k.Content == nil && k.Meta == nil && k.ContentHybrid == nil && k.MetaHybrid == nil
	switch {
	case none:
		return 0
	case x && k.ContentHybrid == nil && k.MetaHybrid == nil:
		return envelope.Suite1
	case h && k.Content == nil && k.Meta == nil:
		return envelope.Suite2
	}
	return 0
}

// hybridSeed returns a copy of the 32-byte seed of an MLKEM768-X25519
// private key. Bytes of a hybrid hpke.PrivateKey returns the seed held
// by the key itself, not a copy (PQ-ENTWURF 2.3, D04 Nachtrag 56); it is
// therefore cloned at once and never overwritten. The caller wipes the
// copy.
func hybridSeed(k hpke.PrivateKey) ([]byte, error) {
	if k == nil || k.KEM().ID() != keys.HybridKEMID {
		return nil, fmt.Errorf("%w: not an MLKEM768-X25519 key", ErrRecord)
	}
	b, err := k.Bytes()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRecord, err)
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("%w: MLKEM768-X25519 seed has %d bytes", ErrRecord, len(b))
	}
	return bytes.Clone(b), nil
}

// Encode returns the canonical encoding. The caller wipes the result.
// For suite 2 the seeds are copied before they are encoded and only the
// copies are wiped, so encoding the same keys again gives the same bytes
// (PQ-ENTWURF 2.3).
func (k *EpochKeys) Encode() ([]byte, error) {
	if k.MailboxID.IsZero() || k.Epoch == 0 {
		return nil, fmt.Errorf("%w: incomplete epoch keys", ErrRecord)
	}
	var c, m []byte
	var err error
	switch k.suite() {
	case envelope.Suite1:
		c, m = k.Content.Bytes(), k.Meta.Bytes() // copies (crypto/ecdh)
	case envelope.Suite2:
		if c, err = hybridSeed(k.ContentHybrid); err != nil {
			return nil, err
		}
		if m, err = hybridSeed(k.MetaHybrid); err != nil {
			keys.Wipe(c)
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%w: incomplete epoch keys", ErrRecord)
	}
	defer keys.Wipe(c)
	defer keys.Wipe(m)
	return rec.New(EpochKeysSchema).SetBytes(1, k.MailboxID[:]).SetU32(2, k.Epoch).SetBytes(3, c).SetBytes(4, m).SetBytes(5, k.Index[:]).Encode()
}

// DecodeEpochKeys decodes the plaintext of a wrap of an epoch of suite
// suite: content and meta are X25519 keys for suite 1 and seeds of
// MLKEM768-X25519 keys for suite 2 (3.8). Any other suite is rejected.
// The caller passes the suite of the epoch the wrap belongs to and
// checks the keys against it with Matches.
func DecodeEpochKeys(data []byte, suite envelope.Suite) (*EpochKeys, error) {
	if suite != envelope.Suite1 && suite != envelope.Suite2 {
		return nil, fmt.Errorf("%w: unknown suite %d", ErrRecord, suite)
	}
	r, err := rec.Decode(EpochKeysSchema, data)
	if err != nil {
		return nil, err
	}
	k := &EpochKeys{MailboxID: idFromBytes(r.Bytes(1)), Epoch: r.U32(2)}
	c, m, ix := r.Bytes(3), r.Bytes(4), r.Bytes(5)
	defer keys.Wipe(c)
	defer keys.Wipe(m)
	defer keys.Wipe(ix)
	if suite == envelope.Suite2 {
		// NewPrivateKey copies the seed, so c and m may be wiped.
		if k.ContentHybrid, err = hpke.MLKEM768X25519().NewPrivateKey(c); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRecord, err)
		}
		if k.MetaHybrid, err = hpke.MLKEM768X25519().NewPrivateKey(m); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRecord, err)
		}
	} else {
		if k.Content, err = ecdh.X25519().NewPrivateKey(c); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRecord, err)
		}
		if k.Meta, err = ecdh.X25519().NewPrivateKey(m); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRecord, err)
		}
	}
	copy(k.Index[:], ix)
	if k.MailboxID.IsZero() || k.Epoch == 0 {
		return nil, fmt.Errorf("%w: incomplete epoch keys", ErrRecord)
	}
	return k, nil
}

// Matches reports whether the keys belong to epoch e: same mailbox, same
// number, keys in the form of the suite of e, and public keys computed
// from them equal to those in the signed epoch.rec. Keys read in the
// other suite never match (3.8: the reading of the three values is bound
// to the suite of the epoch).
//
// The index key (Index) is deliberately not bound: it is a symmetric HMAC
// key (search marks, 6.1) without a public part, and epoch.rec carries no
// commitment to it, so Matches cannot tell a wrap with another index key
// from the genuine one. What that means: whoever can make a wrap that a
// reader accepts (a user member of the epoch with a valid generation; the
// holder of a revoked generation's key store for a wrap the reader
// countersigned or, during device lost, an own wrap of that generation
// proven by the seed) and holds the content and meta keys of the epoch
// anyway can give that reader an index key of its own choice. It gains no
// access to mail: content and meta keys are checked. It can make the
// reader's search miss mails and the reader's index segments useless to
// the other members (their marks use another key); mails, metadata and
// folders.gml are not affected. A binding would need a new field in
// epoch.rec (a hash of the index key), a format change outside the tasks
// so far.
func (k *EpochKeys) Matches(e *Epoch) bool {
	if e == nil || k.MailboxID != e.MailboxID || k.Epoch != e.Number || k.suite() != e.Suite {
		return false
	}
	switch e.Suite {
	case envelope.Suite1:
		return e.ContentPub != nil && e.MetaPub != nil &&
			k.Content.PublicKey().Equal(e.ContentPub) && k.Meta.PublicKey().Equal(e.MetaPub)
	case envelope.Suite2:
		return sameHybridKEMPub(k.ContentHybrid.PublicKey(), e.ContentHybridPub) &&
			sameHybridKEMPub(k.MetaHybrid.PublicKey(), e.MetaHybridPub)
	}
	return false
}

// Zero wipes the index key and drops the private keys. ecdh keys and the
// MLKEM768-X25519 keys cannot be wiped (DECISIONS D04); the seed that
// Bytes of a hybrid key returns belongs to the key and is never
// overwritten here.
func (k *EpochKeys) Zero() {
	keys.Wipe(k.Index[:])
	k.Content, k.Meta = nil, nil
	k.ContentHybrid, k.MetaHybrid = nil, nil
}

// ---------------------------------------------------------------- metadata

// RcptSchema is one envelope recipient in the metadata.
var RcptSchema = rec.MustSchema("gomail/v1/rec/rcpt",
	rec.Field{Num: 1, Name: "address", Kind: rec.String, MaxLen: MaxAddressLen, Required: true},
)

// MailMetaSchema is the plaintext of <mail-id>.meta.gml (5.2 step 3):
// version counter (section 7), receipt, the SHA-256 of the whole
// encrypted mail file (section 7, S06), size, folder, flags, envelope and
// the header fields a client lists. Header fields are cleaned (valid
// UTF-8, NFC, no control characters) and may be cut (DECISIONS D51).
var MailMetaSchema = rec.MustSchema("gomail/v1/rec/mail-meta",
	rec.Field{Num: 1, Name: "version", Kind: rec.U32, Required: true},
	id16(2, "mail_id", true),
	rec.Field{Num: 3, Name: "received", Kind: rec.I64, Required: true},
	bytes32(4, "mail_hash", true),
	rec.Field{Num: 5, Name: "size", Kind: rec.U32, Required: true},
	id16(6, "folder", true),
	rec.Field{Num: 7, Name: "flags", Kind: rec.U32, Required: true},
	rec.Field{Num: 8, Name: "envelope_from", Kind: rec.String, MaxLen: MaxAddressLen},
	rec.Field{Num: 9, Name: "recipients", Kind: rec.List, Elem: RcptSchema, MaxCount: MaxRecipients, Required: true},
	rec.Field{Num: 10, Name: "from", Kind: rec.String, MaxLen: MaxTextLen},
	rec.Field{Num: 11, Name: "to", Kind: rec.String, MaxLen: MaxTextLen},
	rec.Field{Num: 12, Name: "cc", Kind: rec.String, MaxLen: MaxTextLen},
	rec.Field{Num: 13, Name: "subject", Kind: rec.String, MaxLen: MaxTextLen},
	rec.Field{Num: 14, Name: "date", Kind: rec.String, MaxLen: MaxTextLen},
	rec.Field{Num: 15, Name: "message_id", Kind: rec.String, MaxLen: MaxTextLen},
	rec.Field{Num: 16, Name: "attachment", Kind: rec.U8},
	rec.Field{Num: 17, Name: "headers_parsed", Kind: rec.U8, Required: true},
)

// MailMeta is the content of a metadata file.
type MailMeta struct {
	Version       uint32
	MailID        ID
	Received      int64 // milliseconds since 1970 UTC
	MailHash      [32]byte
	Size          uint32
	Folder        ID
	Flags         uint32
	EnvelopeFrom  string
	Recipients    []string
	From          string
	To            string
	Cc            string
	Subject       string
	Date          string
	MessageID     string
	Attachment    bool
	HeadersParsed bool
}

// Encode returns the canonical encoding.
func (m *MailMeta) Encode() ([]byte, error) {
	if m.Version == 0 || m.MailID.IsZero() || m.Folder.IsZero() || len(m.Recipients) == 0 {
		return nil, fmt.Errorf("%w: incomplete metadata", ErrRecord)
	}
	rcpts := make([]*rec.Record, 0, len(m.Recipients))
	for _, a := range m.Recipients {
		rcpts = append(rcpts, rec.New(RcptSchema).SetString(1, a))
	}
	r := rec.New(MailMetaSchema).
		SetU32(1, m.Version).SetBytes(2, m.MailID[:]).SetI64(3, m.Received).SetBytes(4, m.MailHash[:]).
		SetU32(5, m.Size).SetBytes(6, m.Folder[:]).SetU32(7, m.Flags)
	setOpt := func(n uint8, s string) {
		if s != "" {
			r.SetString(n, s)
		}
	}
	setOpt(8, m.EnvelopeFrom)
	r.SetList(9, rcpts)
	setOpt(10, m.From)
	setOpt(11, m.To)
	setOpt(12, m.Cc)
	setOpt(13, m.Subject)
	setOpt(14, m.Date)
	setOpt(15, m.MessageID)
	if m.Attachment {
		r.SetU8(16, 1)
	}
	parsed := uint8(0)
	if m.HeadersParsed {
		parsed = 1
	}
	return r.SetU8(17, parsed).Encode()
}

// DecodeMailMeta decodes the plaintext of a metadata file.
func DecodeMailMeta(data []byte) (*MailMeta, error) {
	r, err := rec.Decode(MailMetaSchema, data)
	if err != nil {
		return nil, err
	}
	m := &MailMeta{
		Version: r.U32(1), MailID: idFromBytes(r.Bytes(2)), Received: r.I64(3),
		Size: r.U32(5), Folder: idFromBytes(r.Bytes(6)), Flags: r.U32(7),
		EnvelopeFrom: r.String(8), From: r.String(10), To: r.String(11), Cc: r.String(12),
		Subject: r.String(13), Date: r.String(14), MessageID: r.String(15),
	}
	copy(m.MailHash[:], r.Bytes(4))
	for _, e := range r.List(9) {
		m.Recipients = append(m.Recipients, e.String(1))
	}
	// Optional flags are present only when set, so the encoding of every
	// value is unique (compare DECISIONS D18).
	if r.Has(16) {
		if r.U8(16) != 1 {
			return nil, fmt.Errorf("%w: attachment flag", ErrRecord)
		}
		m.Attachment = true
	}
	switch r.U8(17) {
	case 0:
	case 1:
		m.HeadersParsed = true
	default:
		return nil, fmt.Errorf("%w: headers_parsed flag", ErrRecord)
	}
	if m.Version == 0 || m.MailID.IsZero() || m.Folder.IsZero() || len(m.Recipients) == 0 {
		return nil, fmt.Errorf("%w: incomplete metadata", ErrRecord)
	}
	// Optional strings are present only when not empty.
	for _, n := range []uint8{8, 10, 11, 12, 13, 14, 15} {
		if r.Has(n) && r.String(n) == "" {
			return nil, fmt.Errorf("%w: empty optional field %d", ErrRecord, n)
		}
	}
	return m, nil
}

// MetaSignedSchema is the kind-specific part of the signed structure of a
// metadata file (section 7): mailbox, epoch, mail ID, receipt, SHA-256 of
// the encrypted mail file and the version counter. The SHA-256 of the
// encrypted metadata and the ingest generation are already part of the
// signed structure of envelope (file_hash, signer_gen).
var MetaSignedSchema = rec.MustSchema("gomail/v1/rec/meta-signed",
	id16(1, "mailbox_id", true),
	rec.Field{Num: 2, Name: "epoch", Kind: rec.U32, Required: true},
	id16(3, "mail_id", true),
	rec.Field{Num: 4, Name: "received", Kind: rec.I64, Required: true},
	bytes32(5, "mail_hash", true),
	rec.Field{Num: 6, Name: "version", Kind: rec.U32, Required: true},
)

// SignedExtra returns the extra fields signed with a metadata file of
// mailbox mbx and epoch. For consistent metadata (file_id = MailID,
// created = Received, version = Version) it equals MetaSignedExtra of the
// header.
func (m *MailMeta) SignedExtra(mbx ID, epoch uint32) ([]byte, error) {
	return rec.New(MetaSignedSchema).SetBytes(1, mbx[:]).SetU32(2, epoch).SetBytes(3, m.MailID[:]).
		SetI64(4, m.Received).SetBytes(5, m.MailHash[:]).SetU32(6, m.Version).Encode()
}

// MetaSignedExtra builds meta-signed of a metadata file from its clear
// header alone (section 7): mailbox, epoch, file_id (the mail ID),
// created (the time of receipt), version, and the SHA-256 of the whole
// mail file. Every value is in the header or a hash over ciphertext, so
// the server can check a metadata signature without keys.
func MetaSignedExtra(h envelope.Header, mailHash [32]byte) ([]byte, error) {
	if h.Kind != envelope.KindMeta {
		return nil, fmt.Errorf("%w: meta-signed of a %s file", ErrRecord, h.Kind)
	}
	if h.Version == 0 || h.Epoch == 0 || ID(h.MailboxID).IsZero() || ID(h.FileID).IsZero() {
		return nil, fmt.Errorf("%w: incomplete header for meta-signed", ErrRecord)
	}
	return rec.New(MetaSignedSchema).SetBytes(1, h.MailboxID[:]).SetU32(2, h.Epoch).SetBytes(3, h.FileID[:]).
		SetI64(4, h.Created).SetBytes(5, mailHash[:]).SetU32(6, h.Version).Encode()
}

// ------------------------------------------------------------ term lists

// TermSchema is one term of a mail (5.4).
var TermSchema = rec.MustSchema("gomail/v1/rec/term",
	rec.Field{Num: 1, Name: "term", Kind: rec.String, MaxLen: MaxTermLen, Required: true},
)

// PendingEntrySchema is one mail in a term list: either the marker
// "unprocessed" (5.2 step 3) or the terms of the mail (5.4).
var PendingEntrySchema = rec.MustSchema("gomail/v1/rec/pending-entry",
	id16(1, "mail_id", true),
	rec.Field{Num: 2, Name: "unprocessed", Kind: rec.U8},
	rec.Field{Num: 3, Name: "terms", Kind: rec.List, Elem: TermSchema, MaxCount: MaxTerms},
)

// PendingSchema is the plaintext of pending/<n>/<batch-id>.gml: mailbox,
// epoch and up to 100 entries (5.4). A marker is a pending file with one
// unprocessed entry whose file ID is the mail ID.
var PendingSchema = rec.MustSchema("gomail/v1/rec/pending",
	id16(1, "mailbox_id", true),
	rec.Field{Num: 2, Name: "epoch", Kind: rec.U32, Required: true},
	rec.Field{Num: 3, Name: "entries", Kind: rec.List, Elem: PendingEntrySchema, MaxCount: MaxBatch, Required: true},
)

// PendingEntry is one mail of a term list.
type PendingEntry struct {
	MailID      ID
	Unprocessed bool
	Terms       []string
}

// Pending is the content of a term list or marker.
type Pending struct {
	MailboxID ID
	Epoch     uint32
	Entries   []PendingEntry
}

// Encode returns the canonical encoding.
func (p *Pending) Encode() ([]byte, error) {
	if p.MailboxID.IsZero() || p.Epoch == 0 || len(p.Entries) == 0 {
		return nil, fmt.Errorf("%w: empty term list", ErrRecord)
	}
	entries := make([]*rec.Record, 0, len(p.Entries))
	for _, e := range p.Entries {
		if e.MailID.IsZero() || e.Unprocessed && len(e.Terms) > 0 {
			return nil, fmt.Errorf("%w: invalid term list entry", ErrRecord)
		}
		r := rec.New(PendingEntrySchema).SetBytes(1, e.MailID[:])
		if e.Unprocessed {
			r.SetU8(2, 1)
		} else {
			terms := make([]*rec.Record, 0, len(e.Terms))
			for _, t := range e.Terms {
				terms = append(terms, rec.New(TermSchema).SetString(1, t))
			}
			r.SetList(3, terms)
		}
		entries = append(entries, r)
	}
	return rec.New(PendingSchema).SetBytes(1, p.MailboxID[:]).SetU32(2, p.Epoch).SetList(3, entries).Encode()
}

// DecodePending decodes a term list or marker.
func DecodePending(data []byte) (*Pending, error) {
	r, err := rec.Decode(PendingSchema, data)
	if err != nil {
		return nil, err
	}
	p := &Pending{MailboxID: idFromBytes(r.Bytes(1)), Epoch: r.U32(2)}
	if p.MailboxID.IsZero() || p.Epoch == 0 {
		return nil, fmt.Errorf("%w: term list without mailbox or epoch", ErrRecord)
	}
	entries := r.List(3)
	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: empty term list", ErrRecord)
	}
	for _, e := range entries {
		pe := PendingEntry{MailID: idFromBytes(e.Bytes(1))}
		if pe.MailID.IsZero() {
			return nil, fmt.Errorf("%w: zero mail id", ErrRecord)
		}
		// Exactly one of "unprocessed = 1" and "terms" is present.
		switch {
		case e.Has(2) && !e.Has(3) && e.U8(2) == 1:
			pe.Unprocessed = true
		case !e.Has(2) && e.Has(3):
			for _, t := range e.List(3) {
				pe.Terms = append(pe.Terms, t.String(1))
			}
		default:
			return nil, fmt.Errorf("%w: invalid term list entry", ErrRecord)
		}
		p.Entries = append(p.Entries, pe)
	}
	return p, nil
}

// ------------------------------------------------------------ epoch note

// EpochNoteSchema is mailboxes/<id>/epoch-fallback.rec: the server's note
// that it kept using the last epoch because no epoch for the current
// month existed (2.4, "verwendet die zuletzt vorhandene weiter und
// vermerkt das"). It holds no content, only the epoch, the first and last
// receipt time and the number of mails.
var EpochNoteSchema = rec.MustSchema("gomail/v1/rec/epoch-note",
	id16(1, "mailbox_id", true),
	rec.Field{Num: 2, Name: "epoch", Kind: rec.U32, Required: true},
	rec.Field{Num: 3, Name: "first", Kind: rec.I64, Required: true},
	rec.Field{Num: 4, Name: "last", Kind: rec.I64, Required: true},
	rec.Field{Num: 5, Name: "count", Kind: rec.U32, Required: true},
)

// EpochNote is a decoded epoch-fallback.rec.
type EpochNote struct {
	MailboxID   ID
	Epoch       uint32
	First, Last int64
	Count       uint32
}

// Encode returns the canonical encoding.
func (n *EpochNote) Encode() ([]byte, error) {
	return rec.New(EpochNoteSchema).SetBytes(1, n.MailboxID[:]).SetU32(2, n.Epoch).SetI64(3, n.First).SetI64(4, n.Last).SetU32(5, n.Count).Encode()
}

// DecodeEpochNote decodes epoch-fallback.rec.
func DecodeEpochNote(data []byte) (*EpochNote, error) {
	r, err := rec.Decode(EpochNoteSchema, data)
	if err != nil {
		return nil, err
	}
	return &EpochNote{MailboxID: idFromBytes(r.Bytes(1)), Epoch: r.U32(2), First: r.I64(3), Last: r.I64(4), Count: r.U32(5)}, nil
}

// ---------------------------------------------------------------- journal

// MoveSchema is one rename of a spool transaction.
var MoveSchema = rec.MustSchema("gomail/v1/rec/move",
	rec.Field{Num: 1, Name: "src", Kind: rec.String, MaxLen: MaxPathLen, Required: true},
	rec.Field{Num: 2, Name: "dst", Kind: rec.String, MaxLen: MaxPathLen, Required: true},
)

// JournalSchema is spool/<txn>/journal.rec: the renames of one accepted
// mail from spool/ into the mailboxes, relative to the data directory.
// While it exists, the transaction is not committed; recovery undoes
// every rename it lists (DECISIONS D52).
var JournalSchema = rec.MustSchema("gomail/v1/rec/journal",
	rec.Field{Num: 1, Name: "moves", Kind: rec.List, Elem: MoveSchema, MaxCount: MaxJournal, Required: true},
)

// Move is one rename.
type Move struct{ Src, Dst string }

// EncodeJournal encodes the moves.
func EncodeJournal(moves []Move) ([]byte, error) {
	list := make([]*rec.Record, 0, len(moves))
	for _, m := range moves {
		list = append(list, rec.New(MoveSchema).SetString(1, m.Src).SetString(2, m.Dst))
	}
	return rec.New(JournalSchema).SetList(1, list).Encode()
}

// DecodeJournal decodes the moves. Every path must be a clean relative
// path below the data directory.
func DecodeJournal(data []byte) ([]Move, error) {
	r, err := rec.Decode(JournalSchema, data)
	if err != nil {
		return nil, err
	}
	var moves []Move
	for _, e := range r.List(1) {
		m := Move{Src: e.String(1), Dst: e.String(2)}
		if !safeRel(m.Src) || !safeRel(m.Dst) {
			return nil, fmt.Errorf("%w: unsafe path in journal", ErrRecord)
		}
		moves = append(moves, m)
	}
	return moves, nil
}

// safeRel accepts relative slash-separated paths whose elements are
// non-empty, not "." or "..", and consist of [a-z0-9.-].
func safeRel(p string) bool {
	if p == "" || p[0] == '/' {
		return false
	}
	for _, el := range strings.Split(p, "/") {
		if el == "" || el == "." || el == ".." {
			return false
		}
		for i := 0; i < len(el); i++ {
			c := el[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
				return false
			}
		}
	}
	return true
}

// ------------------------------------------------- platform keys and pins

// Role of a platform key file and of a revoked generation in pin field 7
// (PlatformRevoked, D93 (1)). The values are fixed: identity 0, admin 1,
// ingest 2 (keys.RoleAdmin, keys.RoleIngest).
const (
	KeyRoleIdentity uint8 = 0
	KeyRoleAdmin          = uint8(keys.RoleAdmin)
	KeyRoleIngest         = uint8(keys.RoleIngest)
)

// PlatformKeySchema is a private platform key file written by
// gomail-ceremony (never into the data directory): role, generation and
// the 32-byte Ed25519 seed. Version 1.5 (3.8) adds field 4 seed_mldsa,
// the 32-byte ML-DSA-65 seed: required exactly on a platform with a
// hybrid pin and forbidden otherwise. The file does not say which form
// is expected; the reader is told by its caller: DecodePlatformKey reads
// the Ed25519 form and rejects field 4, DecodeHybridPlatformKey reads
// the hybrid form and requires it.
var PlatformKeySchema = rec.MustSchema("gomail/v1/rec/platform-key",
	rec.Field{Num: 1, Name: "role", Kind: rec.U8, Required: true},
	rec.Field{Num: 2, Name: "gen", Kind: rec.U32, Required: true},
	bytes32(3, "seed", true),
	bytes32(4, "seed_mldsa", false),
)

// EncodePlatformKey encodes a private key file. The caller wipes the result.
func EncodePlatformKey(role uint8, gen uint32, priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize || gen == 0 {
		return nil, fmt.Errorf("%w: invalid platform key", ErrRecord)
	}
	return rec.New(PlatformKeySchema).SetU8(1, role).SetU32(2, gen).SetBytes(3, priv.Seed()).Encode()
}

// DecodePlatformKey decodes a private key file of a platform with an
// Ed25519 pin. A file with field 4 (the ML-DSA seed of a hybrid
// platform) is rejected (keys.ErrForm): it belongs to a hybrid pin and
// is read with DecodeHybridPlatformKey.
func DecodePlatformKey(data []byte) (role uint8, gen uint32, priv ed25519.PrivateKey, err error) {
	r, err := rec.Decode(PlatformKeySchema, data)
	if err != nil {
		return 0, 0, nil, err
	}
	seed := r.Bytes(3)
	defer keys.Wipe(seed)
	if r.Has(4) {
		ml := r.Bytes(4)
		keys.Wipe(ml)
		return 0, 0, nil, fmt.Errorf("%w: %w: key file with an ML-DSA seed on a platform without hybrid pin", ErrRecord, keys.ErrForm)
	}
	if r.U32(2) == 0 || r.U8(1) > KeyRoleIngest {
		return 0, 0, nil, fmt.Errorf("%w: invalid platform key", ErrRecord)
	}
	return r.U8(1), r.U32(2), ed25519.NewKeyFromSeed(seed), nil
}

// EncodeHybridPlatformKey encodes a private key file of a platform with
// a hybrid pin: both seeds of priv (Ed25519 and ML-DSA-65). The caller
// wipes the result.
func EncodeHybridPlatformKey(role uint8, gen uint32, priv *keys.HybridPrivateKey) ([]byte, error) {
	if gen == 0 || priv == nil || priv.Public() == nil {
		return nil, fmt.Errorf("%w: invalid platform key", ErrRecord)
	}
	ml := priv.MLDSA.Bytes() // the seed, a copy (crypto/mldsa)
	defer keys.Wipe(ml)
	if len(ml) != 32 {
		return nil, fmt.Errorf("%w: invalid platform key", ErrRecord)
	}
	return rec.New(PlatformKeySchema).SetU8(1, role).SetU32(2, gen).SetBytes(3, priv.Ed25519.Seed()).SetBytes(4, ml).Encode()
}

// DecodeHybridPlatformKey decodes a private key file of a platform with
// a hybrid pin. Field 4 is required (keys.ErrForm without it).
func DecodeHybridPlatformKey(data []byte) (role uint8, gen uint32, priv *keys.HybridPrivateKey, err error) {
	r, err := rec.Decode(PlatformKeySchema, data)
	if err != nil {
		return 0, 0, nil, err
	}
	seed := r.Bytes(3)
	defer keys.Wipe(seed)
	if !r.Has(4) {
		return 0, 0, nil, fmt.Errorf("%w: %w: key file without ML-DSA seed on a platform with hybrid pin", ErrRecord, keys.ErrForm)
	}
	ml := r.Bytes(4)
	defer keys.Wipe(ml)
	if r.U32(2) == 0 || r.U8(1) > KeyRoleIngest {
		return 0, 0, nil, fmt.Errorf("%w: invalid platform key", ErrRecord)
	}
	// NewPrivateKey copies the seed, so ml may be wiped.
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), ml)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("%w: ML-DSA seed: %v", ErrRecord, err)
	}
	return r.U8(1), r.U32(2), &keys.HybridPrivateKey{Ed25519: ed25519.NewKeyFromSeed(seed), MLDSA: sk}, nil
}

// Limits of the pin and of the witness list (translog doc.go "Pin"). The
// package translog keeps constants of the same value (MaxPinFile,
// MaxPinFileEd25519, MaxOrigin, MaxWitnesses, MaxIdentities;
// store.MaxOrigin is in checkpoint.go) and its tests check that they
// agree; store cannot import translog.
//
// Version 1.5 (3.8, Entwurf 2.14): a pin carries its form itself, so no
// form is known before it is read. Every pin is therefore read with the
// limit of the hybrid form, MaxPinFile = 640 KiB (the largest hybrid pin
// of 256 identities, 16 witnesses and 512 revoked generations takes
// 596,525 bytes), and a pin that is not hybrid is refused after decoding
// when its encoding exceeds MaxPinFileEd25519 = 64 KiB, the limit it had
// before version 1.5 (the largest pin without ML-DSA keys takes about 23
// KiB, with MaxPinRevoked elements in field 7 (D93) about 61 KiB;
// translog TestPinSize). DecodePlatformPin and PlatformPin.Encode apply
// both; ReadPlatformPin and the pin reader of gomail-server read with
// MaxPinFile.
const (
	// MaxPinFile is the read limit for identity-<gen>.pin in either form
	// (ReadPlatformPin, the pin reader of gomail-server).
	MaxPinFile = 640 << 10
	// MaxPinFileEd25519 is the largest encoding of a pin that is not
	// hybrid (no field 9), checked after decoding.
	MaxPinFileEd25519 = 64 << 10
	// MaxPinWitnesses is the most witnesses of a pin
	// (translog.MaxWitnesses).
	MaxPinWitnesses = 16
	// MaxWitnessName is the longest witness name (witness.MaxName).
	MaxWitnessName = 64
	// MaxPinIdentities is the longest identity list of a pin
	// (translog.MaxIdentities).
	MaxPinIdentities = 256
	// MaxPinRevoked is the most elements of field 7 of a pin
	// (translog.MaxRevoked, D93 (1)).
	MaxPinRevoked = 2 * MaxPinIdentities
)

// logSignerName is the note name of the log key (translog.LogSignerName);
// no witness may use it.
const logSignerName = "gomail-log"

// WitnessSchema is one witness: its note name and Ed25519 public key
// (translog doc.go "Pin", field 5; the element of platform/witnesses.rec,
// package witness). The verifier key line is derived
// (note.NewEd25519VerifierKey), so the key hash is never stored and cannot
// disagree with the key. Version 1.5 (3.8) adds field 3 pub_mldsa, the
// ML-DSA-65 key of a hybrid witness: present exactly in a hybrid pin or
// witness list, which carries it for every witness (ganz oder gar
// nicht, 3.5 rule 9).
var WitnessSchema = rec.MustSchema("gomail/v1/rec/witness",
	rec.Field{Num: 1, Name: "name", Kind: rec.String, MaxLen: MaxWitnessName, Required: true},
	rec.Field{Num: 2, Name: "pub", Kind: rec.Bytes, Size: ed25519.PublicKeySize, Required: true},
	rec.Field{Num: 3, Name: "pub_mldsa", Kind: rec.Bytes, Size: keys.MLDSAPublicKeySize},
)

// PlatformIdentitySchema is one generation of the platform identity in
// the identity list of a pin (field 8). Version 1.5 (3.8) adds field 3
// pub_mldsa, the ML-DSA-65 key of a hybrid identity generation: present
// exactly in a hybrid pin, for every generation of its list.
var PlatformIdentitySchema = rec.MustSchema("gomail/v1/rec/platform-identity",
	rec.Field{Num: 1, Name: "gen", Kind: rec.U32, Required: true},
	rec.Field{Num: 2, Name: "pub", Kind: rec.Bytes, Size: ed25519.PublicKeySize, Required: true},
	rec.Field{Num: 3, Name: "pub_mldsa", Kind: rec.Bytes, Size: keys.MLDSAPublicKeySize},
)

// PlatformRevokedSchema is one revoked platform key generation in field 7
// of a pin (D93 (1), translog doc.go "Pin"): its role (KeyRoleIdentity,
// KeyRoleAdmin or KeyRoleIngest), its generation, the log size from which
// on what the generation issues or concerns is invalid (revoked_at_size)
// and the time in milliseconds from which on its signatures over
// metadata and heads are invalid (revoked_at_time). Both come from a
// witness-confirmed head the operator reads before the ceremony.
var PlatformRevokedSchema = rec.MustSchema("gomail/v1/rec/platform-revoked",
	rec.Field{Num: 1, Name: "role", Kind: rec.U8, Required: true},
	rec.Field{Num: 2, Name: "gen", Kind: rec.U32, Required: true},
	rec.Field{Num: 3, Name: "revoked_at_size", Kind: rec.I64, Required: true},
	rec.Field{Num: 4, Name: "revoked_at_time", Kind: rec.I64, Required: true},
)

// PlatformPinSchema is the platform identity a client trusts (2.3, "im
// Client hinterlegt") and the anchor of the transparency log (Q4,
// translog doc.go "Pin"):
//
//	1 gen            the current identity generation
//	2 pub            its key
//	3 dev            1 for a development ceremony, else 0
//	4 origin         the log origin (CheckPinOrigin)
//	5 witnesses      the pinned witnesses (WitnessSchema), unique names and keys
//	6 min_witnesses  quorum: 1 <= min <= len(witnesses), 2*min > len(witnesses)
//	7 revoked        optional: revoked generations (PlatformRevokedSchema, CheckPinRevoked)
//	8 identities     every identity generation from 1 to gen (PlatformIdentitySchema)
//	9 pub_mldsa      optional: the ML-DSA-65 key of the current identity (version 1.5)
//
// Field 7 (D93 (1)) is optional and never encoded empty: a pin without
// revoked generations has no field 7 and keeps the encoding it had before
// D93 byte for byte; a pin with a present but empty field 7 is refused.
//
// Field 9 (version 1.5, 3.8) makes the pin hybrid: it is present exactly
// when every element of fields 8 and 5 carries its field 3, and then
// equals field 3 of the last element of field 8, as field 2 equals its
// Ed25519 key. A pin is hybrid entirely or not at all (3.5 rule 9); a
// pin that mixes the forms is refused (CheckPinForm). A pin without
// field 9 has the encoding it had before version 1.5, byte for byte.
var PlatformPinSchema = rec.MustSchema("gomail/v1/rec/platform-pin",
	rec.Field{Num: 1, Name: "gen", Kind: rec.U32, Required: true},
	rec.Field{Num: 2, Name: "pub", Kind: rec.Bytes, Size: ed25519.PublicKeySize, Required: true},
	rec.Field{Num: 3, Name: "dev", Kind: rec.U8, Required: true},
	rec.Field{Num: 4, Name: "origin", Kind: rec.String, MaxLen: MaxOrigin, Required: true},
	rec.Field{Num: 5, Name: "witnesses", Kind: rec.List, Elem: WitnessSchema, MaxCount: MaxPinWitnesses, Required: true},
	rec.Field{Num: 6, Name: "min_witnesses", Kind: rec.U32, Required: true},
	rec.Field{Num: 7, Name: "revoked", Kind: rec.List, Elem: PlatformRevokedSchema, MaxCount: MaxPinRevoked},
	rec.Field{Num: 8, Name: "identities", Kind: rec.List, Elem: PlatformIdentitySchema, MaxCount: MaxPinIdentities, Required: true},
	rec.Field{Num: 9, Name: "pub_mldsa", Kind: rec.Bytes, Size: keys.MLDSAPublicKeySize},
)

// Witness is a pinned witness. PubMLDSA is the ML-DSA-65 key of a hybrid
// witness (field 3), nil otherwise.
type Witness struct {
	Name     string
	Pub      ed25519.PublicKey
	PubMLDSA *mldsa.PublicKey
}

// PlatformIdentity is one generation of the platform identity. PubMLDSA
// is its ML-DSA-65 key in a hybrid pin (field 3), nil otherwise.
type PlatformIdentity struct {
	Gen      uint32
	Pub      ed25519.PublicKey
	PubMLDSA *mldsa.PublicKey
}

// Key returns the identity key of the generation in its form.
func (id PlatformIdentity) Key() keys.SignerKey {
	return keys.SignerKey{Ed25519: id.Pub, MLDSA: id.PubMLDSA}
}

// SameMLDSAPub reports whether a and b are the same optional ML-DSA-65
// key: both absent, or both present and equal. Copy and comparison
// sites of pin and witness entries (Entwurf 2.10, O13) compare both
// parts of a key with it.
func SameMLDSAPub(a, b *mldsa.PublicKey) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(b)
}

// decodeMLDSAPub decodes an optional ML-DSA-65 field of exactly
// keys.MLDSAPublicKeySize bytes (the schema fixes the length).
func decodeMLDSAPub(r *rec.Record, n uint8) (*mldsa.PublicKey, error) {
	if !r.Has(n) {
		return nil, nil
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), r.Bytes(n))
	if err != nil {
		return nil, fmt.Errorf("%w: field %d is not an ML-DSA-65 key", ErrRecord, n)
	}
	return pk, nil
}

// PlatformRevoked is a revoked platform key generation (pin field 7,
// D93): Role is KeyRoleIdentity, KeyRoleAdmin or KeyRoleIngest, AtSize
// the log size revoked_at_size and AtTime the time revoked_at_time in
// milliseconds since 1970 UTC. What the generation issues or concerns
// from log index AtSize on, and what it signs with a time from AtTime
// on, is invalid; for an identity generation also what the admin and
// ingest generations it certified do from then on (translog doc.go
// "Platform generations").
type PlatformRevoked struct {
	Role   uint8
	Gen    uint32
	AtSize int64
	AtTime int64
}

// PlatformPin is a trusted platform identity together with the anchor of
// the transparency log.
type PlatformPin struct {
	Gen uint32
	Pub ed25519.PublicKey
	// PubMLDSA is field 9, the ML-DSA-65 key of the current identity:
	// set exactly for a hybrid pin (IsHybrid).
	PubMLDSA     *mldsa.PublicKey
	Dev          bool
	Origin       string
	Witnesses    []Witness
	MinWitnesses int
	// Revoked lists the revoked platform generations (field 7) in the
	// canonical order of CheckPinRevoked; empty for a pin without field
	// 7.
	Revoked []PlatformRevoked
	// Identities lists every identity generation from 1 to Gen in
	// ascending order; the last element is (Gen, Pub).
	Identities []PlatformIdentity
}

// IsHybrid reports whether p is a hybrid pin: its current identity
// carries an ML-DSA-65 key (field 9, 2.3). A pin that passed
// DecodePlatformPin or Encode then carries one for every identity and
// every witness (CheckPinForm).
func (p *PlatformPin) IsHybrid() bool { return p != nil && p.PubMLDSA != nil }

// Key returns the current identity key (fields 2 and 9) in its form.
func (p *PlatformPin) Key() keys.SignerKey { return keys.SignerKey{Ed25519: p.Pub, MLDSA: p.PubMLDSA} }

// FindRevoked returns the element of field 7 for (role, gen) and whether
// there is one.
func (p *PlatformPin) FindRevoked(role uint8, gen uint32) (PlatformRevoked, bool) {
	for _, r := range p.Revoked {
		if r.Role == role && r.Gen == gen {
			return r, true
		}
	}
	return PlatformRevoked{}, false
}

// CheckPinRevoked checks field 7 of a pin of identity generation gen
// (D93 (1), translog.CheckRevoked): at most MaxPinRevoked elements; every
// role KeyRoleIdentity, KeyRoleAdmin or KeyRoleIngest; every generation
// at least 1, and an identity generation below gen (a pin cannot revoke
// its own current identity, and a revoked identity generation is always
// in its identity list); revoked_at_size from 1 to MaxCheckpointSize
// (the size of a signed head) and revoked_at_time not negative; the
// elements in strictly ascending order of (role, gen), which also
// excludes two elements for one generation. An empty list is valid (a
// pin without field 7).
func CheckPinRevoked(list []PlatformRevoked, gen uint32) error {
	if len(list) > MaxPinRevoked {
		return fmt.Errorf("%w: %d revoked generations", ErrRecord, len(list))
	}
	for i, r := range list {
		switch {
		case r.Role > KeyRoleIngest:
			return fmt.Errorf("%w: revoked generation of an unknown role", ErrRecord)
		case r.Gen == 0:
			return fmt.Errorf("%w: revoked generation 0", ErrRecord)
		case r.Role == KeyRoleIdentity && r.Gen >= gen:
			return fmt.Errorf("%w: the pin revokes its own or a later identity generation", ErrRecord)
		case r.AtSize < 1 || r.AtSize > MaxCheckpointSize:
			return fmt.Errorf("%w: revoked_at_size out of range", ErrRecord)
		case r.AtTime < 0:
			return fmt.Errorf("%w: revoked_at_time out of range", ErrRecord)
		}
		if i > 0 {
			p := list[i-1]
			if p.Role > r.Role || p.Role == r.Role && p.Gen >= r.Gen {
				return fmt.Errorf("%w: revoked generations not in canonical order or repeated", ErrRecord)
			}
		}
	}
	return nil
}

// CheckPinOrigin reports whether o is a valid log origin: 1 to
// MaxOrigin bytes of printable ASCII (0x21 to 0x7e) without "+"
// (translog.CheckOrigin).
func CheckPinOrigin(o string) error {
	if o == "" || len(o) > MaxOrigin {
		return fmt.Errorf("%w: origin length", ErrRecord)
	}
	if !printableNoPlus(o) {
		return fmt.Errorf("%w: origin must be printable ASCII without spaces and '+'", ErrRecord)
	}
	return nil
}

// CheckWitnessName reports whether name is a valid witness name: 1 to
// MaxWitnessName bytes of printable ASCII without "+" (note forbids "+"
// and spaces in names), and not the name of the log signer
// (witness.CheckName).
func CheckWitnessName(name string) error {
	if name == "" || len(name) > MaxWitnessName {
		return fmt.Errorf("%w: witness name length", ErrRecord)
	}
	if !printableNoPlus(name) {
		return fmt.Errorf("%w: witness name must be printable ASCII without spaces and '+'", ErrRecord)
	}
	if name == logSignerName {
		return fmt.Errorf("%w: witness name of the log signer", ErrRecord)
	}
	return nil
}

func printableNoPlus(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x21 || c > 0x7e || c == '+' {
			return false
		}
	}
	return true
}

// CheckWitnessQuorum reports whether min of n witnesses is an admissible
// quorum: 1 <= min <= n and 2*min > n (translog.CheckQuorum, which gives
// the reasons).
func CheckWitnessQuorum(min, n int) error {
	if n < 1 || min < 1 || min > n || 2*min <= n {
		return fmt.Errorf("%w: quorum %d of %d admits a split view (2*min must exceed the number of witnesses)", ErrRecord, min, n)
	}
	return nil
}

// CheckWitnesses checks a witness list with its quorum: at most
// MaxPinWitnesses witnesses, valid and unique names, keys of
// ed25519.PublicKeySize bytes and unique, and CheckWitnessQuorum. A
// hybrid list (ML-DSA keys, CheckWitnessForms) must also have unique
// ML-DSA keys: no part of a witness key repeats between two witnesses
// (2.7, Entwurf 2.10).
func CheckWitnesses(list []Witness, min int) error {
	if len(list) > MaxPinWitnesses {
		return fmt.Errorf("%w: %d witnesses", ErrRecord, len(list))
	}
	if err := CheckWitnessQuorum(min, len(list)); err != nil {
		return err
	}
	for i, w := range list {
		if err := CheckWitnessName(w.Name); err != nil {
			return err
		}
		if len(w.Pub) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: witness key length", ErrRecord)
		}
		if w.PubMLDSA != nil && !validMLDSAPub(w.PubMLDSA) {
			return fmt.Errorf("%w: witness ML-DSA key", ErrRecord)
		}
		for _, o := range list[:i] {
			if o.Name == w.Name || o.Pub.Equal(w.Pub) {
				return fmt.Errorf("%w: duplicate witness", ErrRecord)
			}
			if o.PubMLDSA != nil && w.PubMLDSA != nil && o.PubMLDSA.Equal(w.PubMLDSA) {
				return fmt.Errorf("%w: duplicate witness ML-DSA key", ErrRecord)
			}
		}
	}
	return nil
}

// CheckPinForm checks the form of a pin (3.8, 3.5 rule 9): field 9
// (pubMLDSA) is present exactly when every identity of field 8 and every
// witness of field 5 carries its ML-DSA key (field 3), and then equals
// the ML-DSA key of the last identity. A pin that mixes the forms is
// refused (keys.ErrForm).
func CheckPinForm(pubMLDSA *mldsa.PublicKey, ids []PlatformIdentity, ws []Witness) error {
	hybrid := pubMLDSA != nil
	if hybrid && !validMLDSAPub(pubMLDSA) {
		return fmt.Errorf("%w: field 9 is not an ML-DSA-65 key", ErrRecord)
	}
	for _, id := range ids {
		if (id.PubMLDSA != nil) != hybrid {
			return fmt.Errorf("%w: %w: identity generation %d is not in the form of the pin", ErrRecord, keys.ErrForm, id.Gen)
		}
	}
	for _, w := range ws {
		if (w.PubMLDSA != nil) != hybrid {
			return fmt.Errorf("%w: %w: witness is not in the form of the pin", ErrRecord, keys.ErrForm)
		}
	}
	if hybrid && (len(ids) == 0 || !ids[len(ids)-1].PubMLDSA.Equal(pubMLDSA)) {
		return fmt.Errorf("%w: field 9 differs from the ML-DSA key of the current identity", ErrRecord)
	}
	return nil
}

// CheckPinIdentities checks the identity list of a pin (field 8,
// translog.CheckIdentities): 1 to MaxPinIdentities elements with the
// generations 1, 2, ... in this order, every key of
// ed25519.PublicKeySize bytes and distinct from the others (an ML-DSA
// key, where present, as well), and the last element equal to (gen,
// pub). The form of the list (field 3 of its elements) is checked by
// CheckPinForm.
func CheckPinIdentities(list []PlatformIdentity, gen uint32, pub ed25519.PublicKey) error {
	if len(list) == 0 || len(list) > MaxPinIdentities {
		return fmt.Errorf("%w: identity list has %d generations", ErrRecord, len(list))
	}
	for i, id := range list {
		if id.Gen != uint32(i+1) {
			return fmt.Errorf("%w: identity generations must run from 1 without gaps", ErrRecord)
		}
		if len(id.Pub) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: identity key length", ErrRecord)
		}
		if id.PubMLDSA != nil && !validMLDSAPub(id.PubMLDSA) {
			return fmt.Errorf("%w: identity ML-DSA key", ErrRecord)
		}
		for _, o := range list[:i] {
			if o.Pub.Equal(id.Pub) {
				return fmt.Errorf("%w: identity key repeated", ErrRecord)
			}
			if o.PubMLDSA != nil && id.PubMLDSA != nil && o.PubMLDSA.Equal(id.PubMLDSA) {
				return fmt.Errorf("%w: identity ML-DSA key repeated", ErrRecord)
			}
		}
	}
	last := list[len(list)-1]
	if last.Gen != gen || !last.Pub.Equal(pub) {
		return fmt.Errorf("%w: identity list does not end with the current generation", ErrRecord)
	}
	return nil
}

func (p *PlatformPin) check() error {
	if p.Gen == 0 || len(p.Pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid platform pin", ErrRecord)
	}
	if err := CheckPinOrigin(p.Origin); err != nil {
		return err
	}
	if err := CheckWitnesses(p.Witnesses, p.MinWitnesses); err != nil {
		return err
	}
	if err := CheckPinRevoked(p.Revoked, p.Gen); err != nil {
		return err
	}
	if err := CheckPinIdentities(p.Identities, p.Gen, p.Pub); err != nil {
		return err
	}
	return CheckPinForm(p.PubMLDSA, p.Identities, p.Witnesses)
}

// checkPinSize refuses a pin that is not hybrid and whose encoding
// exceeds MaxPinFileEd25519 (3.8): its form is known only after
// decoding, the read limit MaxPinFile is that of the hybrid form.
func (p *PlatformPin) checkPinSize(n int) error {
	if !p.IsHybrid() && n > MaxPinFileEd25519 {
		return fmt.Errorf("%w: pin without ML-DSA keys of %d bytes, at most %d", ErrRecord, n, MaxPinFileEd25519)
	}
	return nil
}

// Encode returns the canonical encoding after checking every rule that
// DecodePlatformPin checks.
func (p *PlatformPin) Encode() ([]byte, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	dev := uint8(0)
	if p.Dev {
		dev = 1
	}
	ws := make([]*rec.Record, 0, len(p.Witnesses))
	for _, w := range p.Witnesses {
		wr := rec.New(WitnessSchema).SetString(1, w.Name).SetBytes(2, w.Pub)
		if w.PubMLDSA != nil {
			wr.SetBytes(3, w.PubMLDSA.Bytes())
		}
		ws = append(ws, wr)
	}
	ids := make([]*rec.Record, 0, len(p.Identities))
	for _, id := range p.Identities {
		ir := rec.New(PlatformIdentitySchema).SetU32(1, id.Gen).SetBytes(2, id.Pub)
		if id.PubMLDSA != nil {
			ir.SetBytes(3, id.PubMLDSA.Bytes())
		}
		ids = append(ids, ir)
	}
	r := rec.New(PlatformPinSchema).SetU32(1, p.Gen).SetBytes(2, p.Pub).SetU8(3, dev).
		SetString(4, p.Origin).SetList(5, ws).SetU32(6, uint32(p.MinWitnesses)).SetList(8, ids)
	if p.PubMLDSA != nil {
		// Absent in a pin that is not hybrid, which keeps its encoding
		// from before version 1.5 byte for byte.
		r.SetBytes(9, p.PubMLDSA.Bytes())
	}
	if len(p.Revoked) > 0 {
		// An empty field 7 is never encoded (canonical form): a pin
		// without revoked generations keeps its encoding byte for byte.
		rv := make([]*rec.Record, 0, len(p.Revoked))
		for _, x := range p.Revoked {
			rv = append(rv, rec.New(PlatformRevokedSchema).SetU8(1, x.Role).SetU32(2, x.Gen).SetI64(3, x.AtSize).SetI64(4, x.AtTime))
		}
		r.SetList(7, rv)
	}
	b, err := r.Encode()
	if err != nil {
		return nil, err
	}
	if err := p.checkPinSize(len(b)); err != nil {
		return nil, err
	}
	return b, nil
}

// DecodePlatformPin decodes a pin strictly: the dev flag 0 or 1, a valid
// origin, a witness list with unique names and keys and an admissible
// quorum (CheckWitnesses, translog doc.go "Witness quorum"), field 7
// absent or a non-empty list that passes CheckPinRevoked, an identity
// list that passes CheckPinIdentities, the form of CheckPinForm (field
// 9 exactly when every identity and witness carries an ML-DSA key) and,
// for a pin that is not hybrid, at most MaxPinFileEd25519 bytes.
func DecodePlatformPin(data []byte) (*PlatformPin, error) {
	r, err := rec.Decode(PlatformPinSchema, data)
	if err != nil {
		return nil, err
	}
	if r.U8(3) > 1 || r.U32(6) > MaxPinWitnesses {
		return nil, fmt.Errorf("%w: invalid platform pin", ErrRecord)
	}
	p := &PlatformPin{Gen: r.U32(1), Pub: ed25519.PublicKey(r.Bytes(2)), Dev: r.U8(3) == 1, Origin: r.String(4), MinWitnesses: int(r.U32(6))}
	if p.PubMLDSA, err = decodeMLDSAPub(r, 9); err != nil {
		return nil, err
	}
	for _, e := range r.List(5) {
		w := Witness{Name: e.String(1), Pub: ed25519.PublicKey(e.Bytes(2))}
		if w.PubMLDSA, err = decodeMLDSAPub(e, 3); err != nil {
			return nil, err
		}
		p.Witnesses = append(p.Witnesses, w)
	}
	if r.Has(7) {
		// An empty list is never encoded (canonical form).
		list := r.List(7)
		if len(list) == 0 {
			return nil, fmt.Errorf("%w: empty list of revoked generations", ErrRecord)
		}
		p.Revoked = make([]PlatformRevoked, 0, len(list))
		for _, e := range list {
			p.Revoked = append(p.Revoked, PlatformRevoked{Role: e.U8(1), Gen: e.U32(2), AtSize: e.I64(3), AtTime: e.I64(4)})
		}
	}
	for _, e := range r.List(8) {
		id := PlatformIdentity{Gen: e.U32(1), Pub: ed25519.PublicKey(e.Bytes(2))}
		if id.PubMLDSA, err = decodeMLDSAPub(e, 3); err != nil {
			return nil, err
		}
		p.Identities = append(p.Identities, id)
	}
	if err := p.check(); err != nil {
		return nil, err
	}
	if err := p.checkPinSize(len(data)); err != nil {
		return nil, err
	}
	return p, nil
}

// ------------------------------------------------------------------- text

// CleanText makes s storable in a record string field of at most max
// bytes (3.6 rule 3): invalid UTF-8 becomes U+FFFD, control characters
// other than tab become spaces, the result is in NFC and cut at a
// character boundary so that it stays in NFC. Control characters are
// the C0 set (U+0000-U+001F), DEL (U+007F), the C1 set (U+0080-U+009F,
// among them the single-character CSI and OSC of a terminal) and the
// bidirectional embeddings, overrides and isolates (U+202A-U+202E,
// U+2066-U+2069), which reorder what a terminal shows (task 13b
// finding 6).
func CleanText(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(s) > 4*max+16 {
		s = s[:4*max+16]
	}
	s = strings.ToValidUTF8(s, "�")
	s = strings.Map(func(r rune) rune {
		if isControl(r) {
			return ' '
		}
		return r
	}, s)
	s = norm.NFC.String(s)
	// Normalizing a prefix can make it longer again (a few characters
	// expand under NFC); the cut point shrinks on every round, so the loop
	// ends.
	for limit := max; len(s) > max; limit-- {
		cut := limit
		if cut > len(s) {
			cut = len(s)
		}
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = norm.NFC.String(s[:cut])
	}
	return s
}

// isControl reports whether CleanText replaces r: a control character
// other than tab, or a bidirectional formatting character.
func isControl(r rune) bool {
	switch {
	case r < 0x20:
		return r != '\t'
	case r >= 0x7f && r <= 0x9f:
		return true
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		return true
	}
	return false
}

// ------------------------------------------------------ address assignment

// AddressSchema is a signed address assignment (2.3): address, mailbox,
// valid from, generation of the admin key and the signature of the admin
// key under the short name "address" (3.7) over the record without
// field 5. It goes into the transparency log; addresses.json is only the
// server's working copy.
var AddressSchema = rec.MustSchema("gomail/v1/rec/address",
	rec.Field{Num: 1, Name: "address", Kind: rec.String, MaxLen: 254, Required: true},
	id16(2, "mailbox_id", true),
	rec.Field{Num: 3, Name: "valid_from", Kind: rec.I64, Required: true},
	rec.Field{Num: 4, Name: "admin_gen", Kind: rec.U32, Required: true},
	sigField(5),
)

// AddressAssignment is a decoded address record.
type AddressAssignment struct {
	Address   string
	MailboxID ID
	ValidFrom int64
	AdminGen  uint32
	Signature []byte
}

func (a *AddressAssignment) record(withSig bool) *rec.Record {
	r := rec.New(AddressSchema).SetString(1, a.Address).SetBytes(2, a.MailboxID[:]).SetI64(3, a.ValidFrom).SetU32(4, a.AdminGen)
	if withSig {
		r.SetBytes(5, a.Signature)
	}
	return r
}

func (a *AddressAssignment) check() error {
	if n, err := NormalizeAddress(a.Address); err != nil || n != a.Address {
		return fmt.Errorf("%w: address not normalized", ErrRecord)
	}
	if a.MailboxID.IsZero() || a.AdminGen == 0 {
		return fmt.Errorf("%w: incomplete address assignment", ErrRecord)
	}
	return nil
}

// Sign signs the assignment with the admin key of generation AdminGen.
func (a *AddressAssignment) Sign(admin ed25519.PrivateKey) error {
	if err := a.check(); err != nil {
		return err
	}
	tbs, err := a.record(false).Encode()
	if err != nil {
		return err
	}
	a.Signature, err = keys.Sign(admin, keys.DomainAddress, tbs)
	return err
}

// SignHybrid signs the assignment in hybrid form with the hybrid admin
// key of generation AdminGen (3.7).
func (a *AddressAssignment) SignHybrid(admin *keys.HybridPrivateKey) error {
	if err := a.check(); err != nil {
		return err
	}
	tbs, err := a.record(false).Encode()
	if err != nil {
		return err
	}
	a.Signature, err = keys.SignHybrid(admin, keys.DomainAddress, tbs)
	return err
}

// Encode returns the canonical encoding of a signed assignment.
func (a *AddressAssignment) Encode() ([]byte, error) {
	if err := a.check(); err != nil {
		return nil, err
	}
	if err := checkSigLen(a.Signature, "address assignment"); err != nil {
		return nil, err
	}
	return a.record(true).Encode()
}

// VerifyBy checks the signature with admin, the admin key of generation
// AdminGen in its form, from its verified certificate (3.5 rule 8): a
// hybrid admin key accepts only a hybrid signature, an Ed25519 key only
// an Ed25519 signature (keys.ErrForm otherwise).
func (a *AddressAssignment) VerifyBy(admin keys.SignerKey) error {
	if err := checkSignerForm(a.Signature, admin, "address assignment"); err != nil {
		return err
	}
	tbs, err := a.record(false).Encode()
	if err != nil {
		return err
	}
	if !keys.VerifyAs(admin, keys.DomainAddress, tbs, a.Signature) {
		return keys.ErrSignature
	}
	return nil
}

// Verify checks the Ed25519 signature with the admin key. It sees only
// an Ed25519 key: a hybrid signature never verifies here (VerifyBy).
func (a *AddressAssignment) Verify(admin ed25519.PublicKey) error {
	tbs, err := a.record(false).Encode()
	if err != nil {
		return err
	}
	if !keys.Verify(admin, keys.DomainAddress, tbs, a.Signature) {
		return keys.ErrSignature
	}
	return nil
}

// DecodeAddressAssignment decodes a signed address record.
func DecodeAddressAssignment(data []byte) (*AddressAssignment, error) {
	r, err := rec.Decode(AddressSchema, data)
	if err != nil {
		return nil, err
	}
	if !r.Has(5) {
		return nil, fmt.Errorf("%w: address assignment is not signed", ErrRecord)
	}
	if err := checkSigLen(r.Bytes(5), "address assignment"); err != nil {
		return nil, err
	}
	a := &AddressAssignment{Address: r.String(1), MailboxID: idFromBytes(r.Bytes(2)), ValidFrom: r.I64(3), AdminGen: r.U32(4), Signature: r.Bytes(5)}
	if err := a.check(); err != nil {
		return nil, err
	}
	return a, nil
}
