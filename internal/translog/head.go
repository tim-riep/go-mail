package translog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/tim-riep/go-mail/internal/keys"
)

// ErrHead reports a tree head that is malformed, has a wrong origin,
// lacks a valid log signature, goes back in time or lies in the future.
var ErrHead = errors.New("translog: invalid tree head")

// Head format and limits (QUESTIONS Q4, 3.7 last paragraph).
const (
	// LogSignerName is the note signer name of the log key (Q4). The key
	// itself is a parameter (NewLogSigner); with Q4 it is the ingest key.
	LogSignerName = "gomail-log"
	// MaxOrigin is the longest origin. Requirement on task 02: the
	// record gomail/v1/rec/checkpoint, which task 02 adds to store in
	// parallel and which does not exist yet, must allow an origin of 128
	// bytes (doc.go "Client checkpoints").
	MaxOrigin = 128
	// MaxTreeSize is the largest tree size (and the bound of every entry
	// index, which is below it) this module accepts: in a head, in a
	// proof, in tree.rec, in state.json and in the witness protocol.
	// Everything larger is refused before any tlog function is called
	// (task 03b, finding A5: tlog.CheckTree and tlog.CheckRecord do not
	// return for sizes above 2^62, because maxpow2 overflows).
	//
	// Why 2^40: the log holds users, epochs, address assignments and
	// platform certificates, a few entries per user and month; 2^40
	// (about 10^12) entries would need about 2^40 entry files and 64 TiB
	// of tree hashes, far beyond any plausible PoC or production log,
	// while every proof stays below 2*40 hashes and every tlog loop over
	// the bits of a size runs at most 40 times, with a margin of 2^22 to
	// the overflow of tlog. It also keeps sizes exact in a float64 (2^53)
	// for any tool that prints them.
	MaxTreeSize int64 = 1 << 40
	// MaxHeadText is the longest head text: origin, size, hash, time.
	MaxHeadText = MaxOrigin + 20 + 45 + 26 + 4
	// MaxHeadNote is the read limit for a signed head (heads/<n>.sig, the
	// HTTP bodies of the witness protocol): the text and up to
	// MaxSignatures signature lines. It is the limit of every head that
	// is not hybrid; a head of a log with a hybrid pin has
	// MaxHeadNoteHybrid (MaxHeadNoteFor).
	MaxHeadNote = 16 << 10
	// MaxHeadNoteHybrid is the read limit for a signed head of a log
	// with a hybrid pin (version 1.5, PLAN 3.8, Entwurf 2.14): the text of
	// at most MaxHeadText bytes, the hybrid log signature and
	// MaxWitnesses hybrid cosignatures with names of 64 bytes take at most
	// 77,928 bytes (a line of a hybrid key is the name, a space and the
	// base64 of 4 + 3,373 bytes); the largest valid head takes 77,918
	// bytes (size MaxTreeSize, time math.MaxInt64: its text is 10 bytes
	// below MaxHeadText). Which limit applies follows from a form
	// known before the head is read (the pin, the identities a log is
	// opened with, the witness's own key, loghttp.Config.Hybrid), never
	// from the size of the head.
	MaxHeadNoteHybrid = 96 << 10
	// MaxWitnesses is the most witnesses a pin or platform/witnesses.rec
	// may list (witness.MaxWitnesses is this constant).
	MaxWitnesses = 16
	// MaxSignatures is the most signature lines a head may carry: exactly
	// one log signature and one cosignature per witness. Task 03d finding
	// 10: the reserve for a second log key during an ingest rotation is
	// dropped. For the tree of a head at most one ingest generation
	// Covers its time line (LogKey.Covers), and since clients know every
	// certificate in platform/ before they open a head (Verifier.LogKeys,
	// task 03d finding 1), the server signs each head with exactly that
	// generation and stores only that log line (Operator.PublishHead);
	// a second log signature would count for nobody.
	MaxSignatures = 1 + MaxWitnesses
	// MaxHeadAge is the freshness limit of 2.3: a client whose last
	// verified head is older processes no new signatures.
	MaxHeadAge = 24 * time.Hour
	// MaxPendingHeadAge is the freshness limit while an own appended
	// entry is pending (Verifier.Fresh, doc.go "Withheld entries", task
	// 03d finding 7): MaxHeadAge - HeadInterval, 23 hours. A server may
	// keep re-signing heads with a time line that stays at the append
	// time + HeadInterval (witnesses accept an equal time), which never
	// counts as a newer head; the client then stops at the latest
	// HeadInterval + MaxPendingHeadAge = 24 hours after the append, as
	// 2.7 demands ("Zurückhalten eines Widerrufs über 24 Stunden"), not
	// after 25 hours. Reading: the price is that an outage stops a client
	// with a pending entry one hour earlier than one without.
	MaxPendingHeadAge = MaxHeadAge - HeadInterval
	// MaxClockSkew is how far a head time may lie in the future of the
	// verifier's clock (same tolerance as the clock rules of 2.4).
	MaxClockSkew = 5 * time.Minute
	// HeadInterval is the longest time the server lets pass between two
	// signed heads, even when the log does not grow, so that clients and
	// witnesses always find a head well inside MaxHeadAge.
	HeadInterval = time.Hour
)

const timePrefix = "time "

// Head is a tree head of the log: the text of a checkpoint
//
//	<origin>\n
//	<size>\n
//	<root hash, base64>\n
//	time <milliseconds since 1970 UTC>\n
//
// signed as a golang.org/x/mod/sumdb/note by the log key under the name
// LogSignerName and cosigned by witnesses with their own note keys
// (2.7, Q4). The first three lines are the checkpoint format of the Go
// checksum ecosystem (C2SP tlog-checkpoint) with the origin as first
// line; the fourth line is an extension line that only this log uses.
// Witnesses sign the same text, so the time is covered by every
// signature.
//
// Strict form (ParseHeadText): exactly these four lines; the origin is
// 1 to MaxOrigin bytes of printable ASCII (0x21 to 0x7e) without "+";
// size is decimal without sign or leading zeros, at least 1 (a head
// of the empty log is never signed: the ceremony logs the platform
// certificates before the server signs its first head) and at most
// MaxTreeSize; the hash is
// standard base64 with padding of exactly 32 bytes; time is decimal
// without sign or leading zeros. Anything else is rejected.
type Head struct {
	Origin string
	Size   int64
	Hash   tlog.Hash
	Time   int64 // milliseconds since 1970 UTC, clock of the server
	// Sigs are the signatures verified by the verifiers passed to
	// OpenHead (log and witnesses); signatures by unknown keys are not
	// listed and never count.
	Sigs []note.Signature
	// Note is the signed note as read (heads/<size>.sig, HTTP body).
	Note []byte
}

// Text returns the head text (the note text that is signed).
func (h *Head) Text() ([]byte, error) {
	if err := checkOrigin(h.Origin); err != nil {
		return nil, err
	}
	if h.Size < 1 || h.Size > MaxTreeSize || h.Time < 0 {
		return nil, fmt.Errorf("%w: size or time out of range", ErrHead)
	}
	var b bytes.Buffer
	b.WriteString(h.Origin)
	b.WriteByte('\n')
	b.WriteString(strconv.FormatInt(h.Size, 10))
	b.WriteByte('\n')
	b.WriteString(base64.StdEncoding.EncodeToString(h.Hash[:]))
	b.WriteByte('\n')
	b.WriteString(timePrefix)
	b.WriteString(strconv.FormatInt(h.Time, 10))
	b.WriteByte('\n')
	return b.Bytes(), nil
}

// ParseHeadText parses a head text in the strict form described at Head.
// Sigs and Note stay empty.
func ParseHeadText(text []byte) (*Head, error) {
	if len(text) > MaxHeadText {
		return nil, fmt.Errorf("%w: text too long", ErrHead)
	}
	s := string(text)
	if !strings.HasSuffix(s, "\n") {
		return nil, fmt.Errorf("%w: missing final newline", ErrHead)
	}
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	if len(lines) != 4 {
		return nil, fmt.Errorf("%w: a head has exactly four lines", ErrHead)
	}
	h := &Head{Origin: lines[0]}
	if err := checkOrigin(h.Origin); err != nil {
		return nil, err
	}
	size, err := parseDecimal(lines[1])
	if err != nil || size < 1 || size > MaxTreeSize {
		return nil, fmt.Errorf("%w: size", ErrHead)
	}
	h.Size = size
	raw, err := base64.StdEncoding.Strict().DecodeString(lines[2])
	if err != nil || len(raw) != tlog.HashSize || base64.StdEncoding.EncodeToString(raw) != lines[2] {
		return nil, fmt.Errorf("%w: root hash", ErrHead)
	}
	copy(h.Hash[:], raw)
	t, ok := strings.CutPrefix(lines[3], timePrefix)
	if !ok {
		return nil, fmt.Errorf("%w: time line", ErrHead)
	}
	if h.Time, err = parseDecimal(t); err != nil {
		return nil, fmt.Errorf("%w: time", ErrHead)
	}
	return h, nil
}

// parseDecimal accepts a non-negative decimal int64 without sign and
// without leading zeros ("0" itself is allowed).
func parseDecimal(s string) (int64, error) {
	if s == "" || len(s) > 19 || (len(s) > 1 && s[0] == '0') {
		return 0, ErrHead
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, ErrHead
		}
	}
	return strconv.ParseInt(s, 10, 64)
}

func checkOrigin(o string) error {
	if o == "" || len(o) > MaxOrigin {
		return fmt.Errorf("%w: origin length", ErrHead)
	}
	for i := 0; i < len(o); i++ {
		if c := o[i]; c < 0x21 || c > 0x7e || c == '+' {
			return fmt.Errorf("%w: origin must be printable ASCII without spaces and '+'", ErrHead)
		}
	}
	return nil
}

// CheckOrigin reports whether o is a valid origin (see Head).
func CheckOrigin(o string) error { return checkOrigin(o) }

// MaxHeadNoteFor returns the read limit of a signed head of a log in
// the given form: MaxHeadNoteHybrid for a log with a hybrid pin,
// MaxHeadNote otherwise. The caller knows the form before it reads the
// head (MaxHeadNoteHybrid).
func MaxHeadNoteFor(hybrid bool) int {
	if hybrid {
		return MaxHeadNoteHybrid
	}
	return MaxHeadNote
}

// OpenHead parses a signed head (heads/<size>.sig or an HTTP body). It
// verifies every signature line whose key is in known (note.Open: a
// known key with an invalid signature is an error) and parses the text
// strictly. It does not decide whether the signatures suffice: that is
// Verifier.CheckHead for clients and the witness rules for witnesses.
// A note without any signature by a known key is rejected.
//
// Poisoned signature lines (task 03b, finding A2-10): note.Open verifies
// every line whose name and key hash belong to a known key and fails the
// whole note on the first invalid one. A line with the name and key hash
// of a pinned witness but a wrong signature, anywhere in heads/<n>.sig,
// therefore makes the head unopenable for every client. That is a denial
// of service, not a loss of trust: whoever can write heads/ can delete
// the file anyway, and no forged signature is ever accepted. The server
// prevents it on its side: it stores only lines it verified itself
// (Operator.PublishHead, POST /gomail/log/cosign), so an invalid
// cosignature never reaches heads/. OpenHead keeps note.Open's
// behaviour (fail closed on any invalid signature by a known key)
// instead of parsing signature lines itself.
//
// OpenHead reads at most MaxHeadNote bytes, the limit of a head that is
// not hybrid; OpenHeadForm takes the form of the log. Since P6 no code
// of the module calls OpenHead: it stays for the existing tests (and
// as the exported form of a head that is not hybrid), every reader
// calls OpenHeadForm with the form it knows.
func OpenHead(msg []byte, known note.Verifiers) (*Head, error) {
	return OpenHeadForm(msg, known, false)
}

// OpenHeadForm is OpenHead for a log of the given form: a signed head
// longer than MaxHeadNoteFor(hybrid) is refused before it is parsed.
func OpenHeadForm(msg []byte, known note.Verifiers, hybrid bool) (*Head, error) {
	if len(msg) > MaxHeadNoteFor(hybrid) {
		return nil, fmt.Errorf("%w: signed head too long", ErrHead)
	}
	n, err := note.Open(msg, known)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHead, err)
	}
	if len(n.Sigs)+len(n.UnverifiedSigs) > MaxSignatures {
		return nil, fmt.Errorf("%w: too many signatures", ErrHead)
	}
	h, err := ParseHeadText([]byte(n.Text))
	if err != nil {
		return nil, err
	}
	h.Sigs = n.Sigs
	h.Note = append([]byte(nil), msg...)
	return h, nil
}

// NewLogVerifier returns the note verifier of a log key: name
// LogSignerName, key hash as defined by note for Ed25519 keys. With Q4
// the client builds one verifier per certified ingest generation that
// may sign heads (see Verifier.LogKeys).
func NewLogVerifier(pub ed25519.PublicKey) (note.Verifier, error) {
	vkey, err := note.NewEd25519VerifierKey(LogSignerName, pub)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHead, err)
	}
	return note.NewVerifier(vkey)
}

// NewLogSigner returns the note signer of the log for an Ed25519 key.
// The key is a parameter (Q4 proposes the ingest key, the only private
// key the server holds); the signer keeps a reference to priv and never
// copies the seed into a string, so the caller can wipe priv after use.
//
// Why reusing the ingest key does not confuse signatures: every
// signature under 3.7 is over "gomail/v1/sig/" || short name || 0x00 ||
// bytes, while a note text never contains a NUL (note forbids control
// characters other than newline, and Head.Text produces none). The two
// message sets are disjoint.
func NewLogSigner(priv ed25519.PrivateKey) (note.Signer, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: log key has wrong length", ErrHead)
	}
	v, err := NewLogVerifier(priv.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	return &logSigner{hash: v.KeyHash(), priv: priv}, nil
}

type logSigner struct {
	hash uint32
	priv ed25519.PrivateKey
}

func (s *logSigner) Name() string    { return LogSignerName }
func (s *logSigner) KeyHash() uint32 { return s.hash }
func (s *logSigner) Sign(msg []byte) ([]byte, error) {
	if bytes.IndexByte(msg, 0) >= 0 {
		// Never sign anything that could be a message of 3.7.
		return nil, fmt.Errorf("%w: refusing to sign a text with NUL", ErrHead)
	}
	return ed25519.Sign(s.priv, msg), nil
}

// Hybrid note keys (version 1.5; 2.7 "Hybride Zeugen und Köpfe", 3.7,
// D96, D98). The key of a hybrid note signer, of the log or of a
// witness, carries the algorithm byte 0xff, which C2SP "signed-note"
// reserves for signature types without an identifier byte of their own,
// directly followed by the fixed ASCII identifier NoteHybridID (30
// bytes), the Ed25519 key (32 bytes) and the ML-DSA-65 key (1,952
// bytes): 2,015 bytes in all. The key hash is, as for note, the first
// four bytes (big endian) of SHA-256 over the name, a newline (0x0a) and
// that key including the algorithm byte and the identifier, so a hybrid
// key never has the hash of its Ed25519 part alone. A signature line
// carries the key hash (4 bytes) and the hybrid signature (3,373 bytes)
// over the text of the note under the reserved short name
// keys.DomainNote, without the identifier:
//
//	sig = Ed25519(M') || ML-DSA-65(M', context "gomail/v1/hsig"),
//	M'  = "gomail/v1/hsig/note" || 0x00 || text
//
// Which verifier a head or a cosignature is checked with follows from
// the form of the certified key or of the pinned witness entry (3.5 rule
// 8: a hybrid certificate or witness entry gives only a hybrid
// verifier), never from the length of a signature or from the Go type of
// a note.Verifier. An Ed25519 cosignature of a hybrid witness therefore
// never counts: its line names the key hash of the Ed25519 key, which no
// verifier of the witness has, and a line with the hybrid key hash and a
// signature of another length does not verify.
const (
	// NoteAlgHybrid is the algorithm byte of a hybrid note key.
	NoteAlgHybrid = 0xff
	// NoteHybridID is the identifier that follows NoteAlgHybrid; it is
	// compared byte for byte.
	NoteHybridID = "gomail/v1/note/ed25519-mldsa65"
	// NoteHybridKeySize is the size of a hybrid note key with algorithm
	// byte and identifier.
	NoteHybridKeySize = 1 + len(NoteHybridID) + ed25519.PublicKeySize + keys.MLDSAPublicKeySize
)

// noteHybridKey returns the encoding of the hybrid note key of pub
// (NoteAlgHybrid, NoteHybridID, Ed25519, ML-DSA-65), or nil when pub is
// not a valid hybrid key.
func noteHybridKey(pub *keys.HybridPublicKey) []byte {
	if pub == nil || len(pub.Ed25519) != ed25519.PublicKeySize || pub.MLDSA == nil {
		return nil
	}
	ml := pub.MLDSA.Bytes()
	if len(ml) != keys.MLDSAPublicKeySize {
		return nil
	}
	b := make([]byte, 0, NoteHybridKeySize)
	b = append(b, NoteAlgHybrid)
	b = append(b, NoteHybridID...)
	b = append(b, pub.Ed25519...)
	return append(b, ml...)
}

// HybridNoteKey returns the hybrid note key of pub (NoteAlgHybrid,
// NoteHybridID, Ed25519, ML-DSA-65; NoteHybridKeySize bytes), the key
// data of a verifier key line, or nil when pub is not a valid hybrid key.
func HybridNoteKey(pub *keys.HybridPublicKey) []byte { return noteHybridKey(pub) }

// noteKeyHash is the key hash of note: the first four bytes of SHA-256
// over name, a newline and the key with its algorithm byte.
func noteKeyHash(name string, key []byte) uint32 {
	h := sha256.New()
	h.Write([]byte(name))
	h.Write([]byte("\n"))
	h.Write(key)
	return binary.BigEndian.Uint32(h.Sum(nil))
}

// NoteKeyHash returns the key hash of note for name and key (the key
// with its algorithm byte, for a hybrid key HybridNoteKey): the first
// four bytes, big endian, of SHA-256(name || 0x0a || key).
func NoteKeyHash(name string, key []byte) uint32 { return noteKeyHash(name, key) }

// validNoteName reports whether name is a valid note signer name, the
// rule of golang.org/x/mod/sumdb/note: not empty, valid UTF-8, no space
// and no "+".
func validNoteName(name string) bool {
	return name != "" && utf8.ValidString(name) && strings.IndexFunc(name, unicode.IsSpace) < 0 && !strings.Contains(name, "+")
}

// hybridVerifier is the note verifier of a hybrid key.
type hybridVerifier struct {
	name string
	hash uint32
	pub  *keys.HybridPublicKey
}

func (v *hybridVerifier) Name() string    { return v.name }
func (v *hybridVerifier) KeyHash() uint32 { return v.hash }
func (v *hybridVerifier) Verify(msg, sig []byte) bool {
	return keys.VerifyHybrid(v.pub, keys.DomainNote, msg, sig)
}

// newHybridNoteVerifier returns the note verifier of the hybrid key pub
// under name.
func newHybridNoteVerifier(name string, pub *keys.HybridPublicKey) (note.Verifier, error) {
	k := noteHybridKey(pub)
	if k == nil {
		return nil, fmt.Errorf("%w: not a hybrid key", ErrHead)
	}
	if !validNoteName(name) {
		return nil, fmt.Errorf("%w: invalid note name", ErrHead)
	}
	cp := &keys.HybridPublicKey{Ed25519: append(ed25519.PublicKey(nil), pub.Ed25519...), MLDSA: pub.MLDSA}
	return &hybridVerifier{name: name, hash: noteKeyHash(name, k), pub: cp}, nil
}

// NewHybridLogVerifier returns the note verifier of a hybrid log key
// (an ingest key with a hybrid certificate): name LogSignerName, key
// hash over the hybrid note key (NoteAlgHybrid with NoteHybridID).
func NewHybridLogVerifier(pub *keys.HybridPublicKey) (note.Verifier, error) {
	return newHybridNoteVerifier(LogSignerName, pub)
}

// NewLogVerifierFor returns the note verifier of a log key in its form,
// taken from a verified certificate (keys.PlatformCert.Key): a hybrid
// key gives only a hybrid verifier (NewHybridLogVerifier), never one of
// its Ed25519 part; an Ed25519 key gives NewLogVerifier.
func NewLogVerifierFor(k keys.SignerKey) (note.Verifier, error) {
	if k.IsHybrid() {
		return NewHybridLogVerifier(&keys.HybridPublicKey{Ed25519: k.Ed25519, MLDSA: k.MLDSA})
	}
	return NewLogVerifier(k.Ed25519)
}

// NewHybridLogSigner returns the note signer of the log for a hybrid
// key: it signs the head text in hybrid form under keys.DomainNote
// (keys.SignHybrid, deterministic). The signer keeps a reference to
// priv, so the caller can zero priv after use.
func NewHybridLogSigner(priv *keys.HybridPrivateKey) (note.Signer, error) {
	return newHybridSigner(LogSignerName, priv)
}

// NewHybridWitnessSigner returns the note signer of a hybrid witness
// key under name (not LogSignerName): its cosignatures are hybrid
// signatures of the head text under keys.DomainNote (keys.SignHybrid,
// deterministic, so the cosignature of an unchanged head is the same
// line). The signer keeps a reference to priv, so the caller can zero
// priv after use.
func NewHybridWitnessSigner(name string, priv *keys.HybridPrivateKey) (note.Signer, error) {
	if name == LogSignerName {
		return nil, fmt.Errorf("%w: a witness cannot use the log's name", ErrWitness)
	}
	s, err := newHybridSigner(name, priv)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrWitness, err)
	}
	return s, nil
}

func newHybridSigner(name string, priv *keys.HybridPrivateKey) (note.Signer, error) {
	pub := priv.Public()
	if pub == nil {
		return nil, fmt.Errorf("%w: not a hybrid key", ErrHead)
	}
	v, err := newHybridNoteVerifier(name, pub)
	if err != nil {
		return nil, err
	}
	return &hybridSigner{name: name, hash: v.KeyHash(), priv: priv}, nil
}

// hybridSigner is the note signer of a hybrid key (the log's or a
// witness's).
type hybridSigner struct {
	name string
	hash uint32
	priv *keys.HybridPrivateKey
}

func (s *hybridSigner) Name() string    { return s.name }
func (s *hybridSigner) KeyHash() uint32 { return s.hash }
func (s *hybridSigner) Sign(msg []byte) ([]byte, error) {
	if bytes.IndexByte(msg, 0) >= 0 {
		// A head text never holds a NUL (as logSigner).
		return nil, fmt.Errorf("%w: refusing to sign a text with NUL", ErrHead)
	}
	return keys.SignHybrid(s.priv, keys.DomainNote, msg)
}
