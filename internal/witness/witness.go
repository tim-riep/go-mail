// Package witness is the witness of 2.7 ("Zeugen (verbindlich)") and the
// HTTP protocol between the log server and its witnesses. Task 03 fixes
// the interface; task 08 builds the witness and the program
// gomail-witness, task 11 the server side of the protocol.
//
// A witness is a small service on another machine or with another
// operator. It keeps, per log origin, the last head it cosigned, checks
// every new head for consistency with it and cosigns only then. It never
// cosigns two heads of one origin and size with different hashes: for
// each log there is at most one view per witness (2.7). Clients accept a
// head only with cosignatures of MinWitnesses pinned witnesses
// (translog.Verifier).
//
// # Program
//
//	gomail-witness keygen --name <name> --key <file>
//	gomail-witness serve --log <url> --log-key <vkey> [--log-key <vkey>] --origin <origin>
//	                     --key <file> --state <dir> [--interval 10s]
//
// keygen writes a note signer key ("PRIVATE+KEY+<name>+<hash>+<base64>",
// one line, rights 0600, never replaced) and prints the verifier key line
// "<name>+<hash>+<base64>" for witnesses.rec and the client pin. The
// name follows CheckName. serve polls the log (pull); --log-key is the
// verifier key of the log signer (translog.LogSignerName with the ingest
// key, Q4) and is repeated during an ingest rotation, because the
// witness cannot verify ingest certificates itself (Reading: the witness
// operator adds the new key after "gomail-ceremony ingest-rotate").
// --origin pins the origin.
//
// Hybrid witnesses (version 1.5, PLAN 2.7, Entwurf 2.10, task P6): a key
// file written by KeygenHybrid holds the hybrid private line (0xff, the
// identifier translog.NoteHybridID, the Ed25519 seed and the ML-DSA-65
// seed; key.go "Hybrid witness keys"), and the witness cosigns in hybrid
// form (translog.NewHybridWitnessSigner). A witness cosigns only logs in
// the form of its own key: every --log-key has that form (a hybrid line
// "gomail-log+<hash>+<base64(0xff || identifier || Ed25519 || ML-DSA-65)>"
// for a hybrid witness, an Ed25519 line otherwise), else New fails
// (ErrKey with keys.ErrForm). The form of the own key also gives the
// limit of every head the witness reads: translog.MaxHeadNoteHybrid for
// a hybrid witness, translog.MaxHeadNote otherwise. gomail-witness keygen
// writes Ed25519 keys (Keygen) until P8; no command or flag changes.
//
// Additions to 9.2, proposed by task 03: 9.2
// names only "gomail-witness serve --log <url> --key <file>"; the
// command "gomail-witness keygen" and the flags --log-key, --origin,
// --state and --interval are additions.
//
// # Protocol (HTTP, standard library only)
//
// All bodies are text/plain; charset=utf-8. Error bodies are one line of
// ASCII without data from the request. Requests and responses larger
// than their limits are refused (413) before they are read further.
//
//	GET  /gomail/log/head
//	     200  the newest candidate head: a note (translog.Head) signed by
//	          the log, with the cosignatures collected so far
//	     404  the server has not signed a head yet
//	GET  /gomail/log/consistency?from=<n>&to=<m>
//	     n, m decimal without sign or leading zeros,
//	     1 <= n <= m <= translog.MaxTreeSize
//	     200  the proof tlog.ProveTree(m, n), one base64 hash per line
//	          (FormatProof); empty body for n == m
//	     400  malformed, n > m or m > translog.MaxTreeSize (refused
//	          before tlog runs, task 03b finding A5)
//	     404  m larger than the size of the newest candidate head
//	POST /gomail/log/cosign
//	     body: the head as returned by Witness.Cosign: the same text as a
//	          candidate or published head with exactly two signature
//	          lines, the log signature and the witness's own
//	          cosignature; the witness never forwards the cosignatures
//	          of other witnesses that the candidate carried (task 03c
//	          finding 8d)
//	     200  stored; the server opened the body with the log key and
//	          the keys of its working copy witnesses.rec, discarded
//	          every line by a key it does not know (never stored, never
//	          a reason to refuse), merged the verified cosignature into
//	          the candidate and, once the candidate has witnesses.rec's
//	          minimum, wrote heads/<size>.sig
//	          (translog.Operator.PublishHead). Only lines the server
//	          verified are ever kept or stored (finding A2-10)
//	     400  not a well-formed head, or no valid cosignature of a
//	          witness in witnesses.rec left after discarding unknown
//	          lines (nothing to merge)
//	     403  a line with a known name and key hash whose signature does
//	          not verify (the log signature or a cosignature): it is
//	          never merged, because it would make the stored note
//	          unopenable for every client (finding A2-10)
//	     409  the text is neither the current candidate nor the published
//	          head of that size (the witness fetches again)
//	     405  wrong method on any path; 404 any other path
//
// 503 is no status of this protocol, but the server of package loghttp
// answers it, with Connection: close, to POST /cosign and to GET /head
// and GET /consistency without a candidate when it finds no free slot
// of loghttp.MaxVerifying within loghttp.SlotWait. The witness treats a
// 503 like every other unexpected status (ErrProtocol): the round
// fails, is logged, and Serve tries again in the next round
// (Config.Interval). A request whose connection the server closes (a
// restart, a timeout of loghttp.NewHTTPServer) fails like every network
// failure (ErrUnavailable), with the same retry in the next round. A
// keep-alive connection closed while idle (loghttp.IdleTimeout) is
// usually noticed by net/http before the next request, which then
// takes another connection; after an answer with Connection: close
// net/http does not reuse the connection at all. A request sent on a
// reused keep-alive connection can still meet a close of it, whatever
// the cause (the idle timeout, a restart, a timeout of
// loghttp.NewHTTPServer): http.Transport then sends it again, on
// another connection (an idle one of its pool or a new one), if nothing
// of it was written yet (also a POST /cosign, whose body it can send
// again), or if it is a GET (GET /head, GET /consistency) that got no
// byte of an answer. A POST /cosign that was written, and any request
// on a connection used for the first time, fails the round like any
// other closed connection.
//
// Reading: the witness pulls and posts back (the server needs no route
// to the witness and the witness opens no port). The alternative, the
// server pushing heads to a witness endpoint as in the C2SP witness
// protocol, needs a listening witness; it can be added later without
// changing the head format.
//
// # Rules of the witness (Witness.Cosign)
//
//  1. The head opens with one of the configured log keys (ErrSignature)
//     and has the configured origin (ErrOrigin).
//  2. head time <= own clock + translog.MaxClockSkew (ErrTime).
//  3. No state for the origin: trust on first use, cosign.
//  4. State has Fork set: refuse (ErrFork), permanently.
//  5. size < stored size: refuse (ErrConsistency); not permanent, the
//     server may serve an old candidate after a restart.
//  6. size == stored size: hash differs (whatever its time line; the
//     hash is compared first) -> store the head as fork evidence, set
//     Fork, refuse (ErrFork) permanently: two heads of one
//     size signed by the log key prove a split view. Same hash: time >=
//     stored time (ErrTime), cosign (refresh for freshness). Reading
//     (task 03b, finding S5): 2.7 forbids two heads of one size "with
//     different content"; the hash commits to the tree, so the same hash
//     with a time line not earlier (>=) is the same view, and
//     re-signing it is the only way to keep heads inside the 24 hours
//     of 2.3 while the log does not grow (translog doc.go "Heads").
//  7. size > stored size: size <= translog.MaxTreeSize, time >= stored
//     time (ErrTime) and translog.CheckTreeProof(proof, size, hash,
//     stored size, stored hash) (ErrConsistency; not permanent, because
//     an unsigned proof proves nothing against the log).
//  8. The new state is written durably (atomic replace, fsync) before
//     the cosignature leaves the witness, so a crash can never make the
//     witness forget a head it signed.
//
// # State (--state <dir>, rights 0700)
//
//	<dir>/lock                       record lock: one witness per state directory
//	<dir>/<hex SHA-256(origin)>.head the last cosigned head (signed note, as returned)
//	<dir>/<hex SHA-256(origin)>.fork evidence: the refused head of a fork
//
// The key file is outside the state directory. The state directory holds
// no private key.
//
// New creates a missing state directory with rights 0700 and refuses one
// that grants any right to group or others (whoever can delete a .fork
// file could make the witness forget a fork), a key file with rights
// other than owner-only and a key file inside the state directory. The
// stored head is read back only if it carries a valid cosignature by the
// witness's own key and the configured origin (ErrState otherwise); the
// log signature in it is not checked again, so that removing a rotated
// --log-key keeps the state usable. A .fork file sets Fork whatever it
// holds (fail closed).
//
// # Readings of task 08
//
//   - Proof: with no stored head and for a head of the stored size the
//     proof must be empty (ErrConsistency), as for the client
//     (translog.Verifier.CheckHead). Poll requests a proof only for a
//     head larger than the stored one.
//   - Order: the rules run in the order 4, 1, 2, 5, 6, 7 (a forked
//     witness refuses everything first). A head of the stored size with
//     another hash but a time beyond the clock skew is refused with
//     ErrTime and is not recorded as a fork.
//   - Exactly one log signature: a head that carries valid signatures by
//     two configured log keys is refused (ErrProtocol), because the
//     cosign body has exactly two lines (translog.MaxSignatures). The log
//     signature is forwarded only in its canonical base64 encoding
//     (ErrProtocol otherwise).
//   - Repetition: Ed25519 signatures are deterministic, and hybrid ones
//     too (keys.SignHybrid signs ML-DSA-65 with SignDeterministic), so
//     the cosignature of an unchanged head is the same line. Poll does not
//     post it again when the candidate already carries that exact line,
//     and Cosign rewrites the state only when the stored note changes.
//   - POST answers: 200 and 409 end the round without error (409: the
//     next round fetches the new candidate); 400, 403 and every other
//     status are ErrProtocol. Network failures are ErrUnavailable.
//   - HTTP: every request, from sending it to reading the whole
//     response, ends after Config.Timeout (RequestTimeout by default;
//     ErrUnavailable). A body is read at most up to its limit plus one
//     byte (maxHead, MaxProofBody, MaxErrorBody), then the
//     connection is dropped. The protocol knows no redirects: New uses
//     a copy of a client given in Config.HTTP whose CheckRedirect
//     returns http.ErrUseLastResponse, so a 3xx is a status like any
//     other (ErrProtocol) and the caller's client is not changed.
//   - Fork evidence: when the .fork file cannot be written, Fork is
//     still set in memory and the error wraps ErrFork and ErrState;
//     Serve ends with it like with any fork, so the witness never runs
//     on without the evidence on disk (task 08b).
//   - Log lines of the witness carry sizes, the first four bytes of the
//     root hash in hex, status codes and the text of this package's
//     error variables only (never a body or an error from the network).
package witness

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/store"
	"github.com/tim-riep/go-mail/internal/translog"
)

// HTTP paths of the protocol.
const (
	PathHead        = "/gomail/log/head"
	PathConsistency = "/gomail/log/consistency"
	PathCosign      = "/gomail/log/cosign"
	ContentType     = "text/plain; charset=utf-8"
)

// Limits.
const (
	// MaxWitnesses is the most witnesses in witnesses.rec and the pin;
	// a head carries at most one cosignature per witness besides the log
	// signature (translog.MaxSignatures).
	MaxWitnesses = translog.MaxWitnesses
	// MaxName is the longest witness name.
	MaxName = 64
	// MaxKeyFile is the read limit of a key file.
	MaxKeyFile = 512
	// DefaultInterval is the polling interval of serve.
	DefaultInterval = 10 * time.Second
	// RequestTimeout is the default of Config.Timeout.
	RequestTimeout = 30 * time.Second
	// MaxErrorBody is the most of a /cosign response body the witness
	// reads (and discards).
	MaxErrorBody = 1 << 10
)

// Errors. Every error of this package wraps one of them.
var (
	ErrSignature   = errors.New("witness: head is not signed by the log")
	ErrOrigin      = errors.New("witness: head of another origin")
	ErrTime        = errors.New("witness: head time out of range")
	ErrConsistency = errors.New("witness: head is not an extension of the last cosigned head")
	ErrFork        = errors.New("witness: log presented two heads of one size; cosigning stopped")
	ErrState       = errors.New("witness: unusable state directory")
	ErrKey         = errors.New("witness: unusable key")
	ErrProtocol    = errors.New("witness: protocol violation")
	ErrConfig      = errors.New("witness: invalid configuration")
	ErrUnavailable = errors.New("witness: log server not reachable")
)

// sentinels lists the error variables in the order reason checks them.
var sentinels = []error{ErrFork, ErrSignature, ErrOrigin, ErrTime, ErrConsistency, ErrState, ErrKey, ErrConfig, ErrUnavailable, ErrProtocol, ErrWitnesses}

// reason returns the text of the error variable err wraps, never the
// text of a wrapped foreign error (log lines, see the package comment).
func reason(err error) string {
	for _, s := range sentinels {
		if errors.Is(err, s) {
			return s.Error()
		}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "context ended"
	}
	return "witness: unexpected error"
}

// Config configures a witness (gomail-witness serve).
type Config struct {
	Log      string   // base URL of the log server (--log), http or https
	LogKeys  []string // note verifier keys of the log signer (--log-key)
	Origin   string   // pinned origin (--origin), translog.CheckOrigin
	KeyFile  string   // note signer key of the witness (--key), 0600
	StateDir string   // --state
	Interval time.Duration
	// Timeout bounds every HTTP request of the witness, from sending it
	// to reading the whole response; 0 means RequestTimeout.
	Timeout time.Duration
	Now     func() time.Time
	// HTTP is the client for the log server, nil for a default one. New
	// uses a copy whose CheckRedirect refuses to follow redirects
	// (http.ErrUseLastResponse); the client given is not changed.
	HTTP   *http.Client
	Logger *slog.Logger // IDs, sizes and status codes only
}

// State is what the witness keeps per origin.
type State struct {
	Origin string
	// Head is the last cosigned head, nil before the first.
	Head *translog.Head
	// Fork is set for good once two heads of one size differed.
	Fork bool
}

// Witness is a configured witness with its key loaded and its state
// directory locked. Its methods may be called concurrently.
type Witness struct {
	cfg    Config
	signer note.Signer
	known  note.Verifiers // the configured log keys
	own    note.Verifiers // the witness's own key
	// hybrid is the form of the witness's own key (loadKey), which is
	// the form of every configured log key (logVerifiers); it gives the
	// limit of every head the witness reads (maxHead).
	hybrid bool
	base   *url.URL
	client *http.Client
	log    *slog.Logger
	now    func() time.Time
	// write stores a state file durably; tests replace it to simulate a
	// crash before the state is written (rule 8).
	write func(path string, data []byte) error

	mu      sync.Mutex
	release func() // nil once closed
	state   State
	stored  []byte // the note of state.Head as stored, nil before the first
}

// New loads the key, locks the state directory and reads the state.
func New(cfg Config) (*Witness, error) {
	w := &Witness{cfg: cfg, now: cfg.Now, log: cfg.Logger, write: store.WritePrivateFileAtomic}
	if w.now == nil {
		w.now = time.Now
	}
	if w.log == nil {
		w.log = slog.New(slog.DiscardHandler)
	}
	if err := translog.CheckOrigin(cfg.Origin); err != nil {
		return nil, fmt.Errorf("%w: %w: %v", ErrConfig, ErrOrigin, err)
	}
	if cfg.Interval < 0 {
		return nil, fmt.Errorf("%w: negative interval", ErrConfig)
	}
	if w.cfg.Interval == 0 {
		w.cfg.Interval = DefaultInterval
	}
	if cfg.Timeout < 0 {
		return nil, fmt.Errorf("%w: negative timeout", ErrConfig)
	}
	if w.cfg.Timeout == 0 {
		w.cfg.Timeout = RequestTimeout
	}
	// The protocol knows no redirects; a 3xx is a protocol violation
	// like any other unexpected status. A given client is copied, so
	// the caller's client keeps its own CheckRedirect.
	c := http.Client{Timeout: w.cfg.Timeout}
	if cfg.HTTP != nil {
		c = *cfg.HTTP
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	w.client = &c
	base, err := parseBase(cfg.Log)
	if err != nil {
		return nil, err
	}
	w.base = base
	var logHybrid bool
	if w.known, logHybrid, err = logVerifiers(cfg.LogKeys); err != nil {
		return nil, err
	}
	if cfg.StateDir == "" || cfg.KeyFile == "" {
		return nil, fmt.Errorf("%w: key file and state directory are required", ErrConfig)
	}
	if err := prepareStateDir(cfg.StateDir); err != nil {
		return nil, err
	}
	if inside(cfg.KeyFile, cfg.StateDir) {
		return nil, fmt.Errorf("%w: the key file must not lie in the state directory", ErrKey)
	}
	signer, own, hybrid, err := loadKeyForm(cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	// A witness cosigns only logs in the form of its own key (2.7, Entwurf
	// 2.10 "Eine Form je Log"): every --log-key has that form.
	if logHybrid != hybrid {
		return nil, fmt.Errorf("%w: %w: the log keys are not in the form of the witness key", ErrKey, keys.ErrForm)
	}
	w.signer, w.own, w.hybrid = signer, note.VerifierList(own), hybrid
	release, err := store.LockFile(filepath.Join(cfg.StateDir, lockFile))
	if err != nil {
		return nil, fmt.Errorf("%w: lock: %w", ErrState, err)
	}
	w.release = release
	if err := w.load(); err != nil {
		release()
		return nil, err
	}
	return w, nil
}

// parseBase checks the base URL of the log server: http or https, a
// host, no user information, query or fragment.
func parseBase(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return nil, fmt.Errorf("%w: --log must be an http or https URL without user, query or fragment", ErrConfig)
	}
	return u, nil
}

// logVerifiers parses the configured verifier keys of the log signer
// and returns their form. The form of a line is its algorithm byte: 0xff
// gives a hybrid key, read with ParseHybridVerifierKey (identifier
// compared byte for byte, canonical base64, hash computed again) and
// verified only in hybrid form (translog.NewHybridLogVerifier); every
// other line is read by note as before version 1.5 (algorithm 1,
// Ed25519). All lines must have one form (ErrKey with keys.ErrForm
// otherwise): a witness cosigns only logs in the form of its own key,
// which New compares with the form returned here (2.7, Entwurf 2.10).
func logVerifiers(vkeys []string) (note.Verifiers, bool, error) {
	if len(vkeys) == 0 {
		return nil, false, fmt.Errorf("%w: no log key", ErrKey)
	}
	var list []note.Verifier
	hybrid := isHybridLine(vkeys[0])
	for _, k := range vkeys {
		if isHybridLine(k) != hybrid {
			return nil, false, fmt.Errorf("%w: %w: log keys in two forms", ErrKey, keys.ErrForm)
		}
		var v note.Verifier
		if hybrid {
			name, pub, err := ParseHybridVerifierKey(k)
			if err != nil {
				return nil, false, fmt.Errorf("%w: log key: %w", ErrKey, err)
			}
			if name != translog.LogSignerName {
				return nil, false, fmt.Errorf("%w: a log key must have the name %s", ErrKey, translog.LogSignerName)
			}
			if v, err = translog.NewHybridLogVerifier(pub); err != nil {
				return nil, false, fmt.Errorf("%w: log key: %v", ErrKey, err)
			}
		} else {
			var err error
			if v, err = note.NewVerifier(k); err != nil {
				return nil, false, fmt.Errorf("%w: log key: %v", ErrKey, err)
			}
		}
		if v.Name() != translog.LogSignerName {
			return nil, false, fmt.Errorf("%w: a log key must have the name %s", ErrKey, translog.LogSignerName)
		}
		for _, o := range list {
			if o.KeyHash() == v.KeyHash() {
				return nil, false, fmt.Errorf("%w: log key given twice", ErrKey)
			}
		}
		list = append(list, v)
	}
	return note.VerifierList(list...), hybrid, nil
}

// maxHead is the read limit of a signed head in the form of the
// witness's own key (translog.MaxHeadNoteFor): MaxHeadNoteHybrid for a
// hybrid witness, MaxHeadNote otherwise (Entwurf 2.14).
func (w *Witness) maxHead() int { return translog.MaxHeadNoteFor(w.hybrid) }

// inside reports whether path lies in dir, after resolving symbolic
// links where possible.
func inside(path, dir string) bool {
	rel, err := filepath.Rel(resolve(dir), resolve(path))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// resolve returns the absolute path of p with symbolic links resolved
// in p or, if p does not exist, in its directory.
func resolve(p string) string {
	a, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	if r, err := filepath.EvalSymlinks(a); err == nil {
		return r
	}
	if r, err := filepath.EvalSymlinks(filepath.Dir(a)); err == nil {
		return filepath.Join(r, filepath.Base(a))
	}
	return a
}

// State returns the state for the configured origin.
func (w *Witness) State() (*State, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.release == nil {
		return nil, fmt.Errorf("%w: witness closed", ErrState)
	}
	s := w.state
	if s.Head != nil {
		h := *s.Head
		h.Sigs = append([]note.Signature(nil), h.Sigs...)
		h.Note = append([]byte(nil), h.Note...)
		s.Head = &h
	}
	return &s, nil
}

// Close releases the state directory. Calling it twice is harmless.
func (w *Witness) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.release != nil {
		w.release()
		w.release = nil
	}
	return nil
}

// openHead applies rule 1 to a signed head from the server: at most
// maxHead bytes (translog.MaxHeadNote, or translog.MaxHeadNoteHybrid for
// a hybrid witness), exactly one valid signature by a
// configured log key (ErrSignature without one, ErrProtocol with two or
// a non-canonical encoding of it), a strict head text (ErrProtocol) and
// the configured origin (ErrOrigin).
func (w *Witness) openHead(msg []byte) (*translog.Head, error) {
	if len(msg) > w.maxHead() {
		return nil, fmt.Errorf("%w: signed head too long", ErrProtocol)
	}
	h, err := translog.OpenHeadForm(msg, w.known, w.hybrid)
	if err != nil {
		var unverified *note.UnverifiedNoteError
		var invalid *note.InvalidSignatureError
		if _, nerr := note.Open(msg, w.known); errors.As(nerr, &unverified) || errors.As(nerr, &invalid) {
			return nil, fmt.Errorf("%w: %v", ErrSignature, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrProtocol, err)
	}
	if len(h.Sigs) != 1 {
		return nil, fmt.Errorf("%w: head carries %d log signatures", ErrProtocol, len(h.Sigs))
	}
	raw, err := base64.StdEncoding.DecodeString(h.Sigs[0].Base64)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != h.Sigs[0].Base64 {
		return nil, fmt.Errorf("%w: log signature not in canonical base64", ErrProtocol)
	}
	if h.Origin != w.cfg.Origin {
		return nil, ErrOrigin
	}
	return h, nil
}

// Cosign applies the rules of the package documentation to a signed
// head and a consistency proof from the stored head, stores the new
// state and returns the body of POST /gomail/log/cosign: the head text
// with exactly the log signature and the witness's own cosignature, no
// other line of the candidate (task 03c finding 8d). The stored state
// keeps the same two lines.
func (w *Witness) Cosign(head []byte, proof tlog.TreeProof) ([]byte, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.release == nil {
		return nil, fmt.Errorf("%w: witness closed", ErrState)
	}
	if w.state.Fork { // rule 4
		return nil, ErrFork
	}
	h, err := w.openHead(head) // rule 1
	if err != nil {
		return nil, err
	}
	if h.Time > w.now().UnixMilli()+translog.MaxClockSkew.Milliseconds() { // rule 2
		return nil, fmt.Errorf("%w: head lies in the future", ErrTime)
	}
	last := w.state.Head
	switch {
	case last == nil: // rule 3
		if len(proof) != 0 {
			return nil, fmt.Errorf("%w: proof without a stored head", ErrConsistency)
		}
	case h.Size < last.Size: // rule 5
		return nil, fmt.Errorf("%w: size %d below the stored size %d", ErrConsistency, h.Size, last.Size)
	case h.Size == last.Size: // rule 6
		if h.Hash != last.Hash {
			return nil, w.fork(head)
		}
		if h.Time < last.Time {
			return nil, fmt.Errorf("%w: head older than the stored head", ErrTime)
		}
		if len(proof) != 0 {
			return nil, fmt.Errorf("%w: proof for a head of the stored size", ErrConsistency)
		}
	default: // rule 7
		if h.Size > translog.MaxTreeSize {
			return nil, fmt.Errorf("%w: size above the limit", ErrProtocol)
		}
		if h.Time < last.Time {
			return nil, fmt.Errorf("%w: head older than the stored head", ErrTime)
		}
		if err := translog.CheckTreeProof(proof, h.Size, h.Hash, last.Size, last.Hash); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrConsistency, err)
		}
	}
	text, err := h.Text()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProtocol, err)
	}
	body, err := note.Sign(&note.Note{Text: string(text), Sigs: h.Sigs[:1]}, w.signer)
	if err != nil {
		return nil, fmt.Errorf("%w: sign: %v", ErrKey, err)
	}
	if !bytes.Equal(body, w.stored) { // rule 8: durable before it leaves
		if err := w.write(w.path(headExt), body); err != nil {
			return nil, fmt.Errorf("%w: write: %w", ErrState, err)
		}
	}
	h.Note = append([]byte(nil), body...)
	w.state.Head, w.stored = h, h.Note
	return append([]byte(nil), body...), nil
}

// fork records the evidence of a split view durably and stops the
// witness for good (rule 6). Fork is set even when the evidence cannot
// be written (fail closed); the error then wraps ErrState as well.
func (w *Witness) fork(head []byte) error {
	w.state.Fork = true
	if err := w.write(w.path(forkExt), head); err != nil {
		return fmt.Errorf("%w (evidence not stored: %w: %w)", ErrFork, ErrState, err)
	}
	return ErrFork
}

// State files.
const (
	lockFile = "lock"
	headExt  = ".head"
	forkExt  = ".fork"
)

// path returns the name of a state file of the configured origin.
func (w *Witness) path(ext string) string {
	sum := sha256.Sum256([]byte(w.cfg.Origin))
	return filepath.Join(w.cfg.StateDir, hex.EncodeToString(sum[:])+ext)
}

// prepareStateDir creates a missing state directory with rights 0700 and
// refuses one that grants rights to group or others.
func prepareStateDir(dir string) error {
	if err := os.Mkdir(dir, 0o700); err == nil {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("%w: %w", ErrState, err)
		}
		if err := store.SyncDir(filepath.Dir(filepath.Clean(dir))); err != nil {
			return fmt.Errorf("%w: %w", ErrState, err)
		}
	} else if !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%w: %w", ErrState, err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrState, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%w: not a directory", ErrState)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: rights %04o, the state directory must be 0700", ErrState, fi.Mode().Perm())
	}
	return nil
}

// load reads the state of the configured origin (under the lock).
func (w *Witness) load() error {
	if err := store.RemoveTemp(w.cfg.StateDir); err != nil {
		return fmt.Errorf("%w: %w", ErrState, err)
	}
	w.state = State{Origin: w.cfg.Origin}
	if _, err := os.Lstat(w.path(forkExt)); err == nil {
		w.state.Fork = true
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %w", ErrState, err)
	}
	data, err := store.ReadFileLimited(w.path(headExt), int64(w.maxHead()))
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrState, err)
	}
	h, err := translog.OpenHeadForm(data, w.own, w.hybrid)
	if err != nil {
		return fmt.Errorf("%w: stored head: %v", ErrState, err)
	}
	if h.Origin != w.cfg.Origin {
		return fmt.Errorf("%w: stored head of another origin", ErrState)
	}
	w.state.Head, w.stored = h, h.Note
	return nil
}
