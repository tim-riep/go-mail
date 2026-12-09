// Package loghttp is the server side of the HTTP protocol between the log
// server and its witnesses (task 11). The protocol itself (paths, bodies,
// status codes) is laid down in package witness ("Protocol"); this
// package serves it from the operator log (translog.Operator) of
// gomail-server.
//
// Reading of task 11: the handlers live in this package and not in
// package witness, so that the witness program carries no server code
// and the server none of the witness's state handling; both share the
// constants, FormatProof and the witnesses.rec decoder of package
// witness.
//
// # Candidate and cadence (translog doc.go "Heads", Operator.SignHead)
//
// The server keeps one candidate head in memory: the newest head it
// signed, with every cosignature collected for its text so far. Tick
// calls Operator.SignHead at most once per MinGap (one minute by
// default, "höchstens einmal je Minute"); the result becomes the new
// candidate when the committed size has grown or when HeadInterval has
// passed since the candidate was signed (re-signature of the same size
// with a new time), and is discarded otherwise. Run calls Tick every
// MinGap, so a new entry is covered by a candidate within about two
// minutes and a head is re-signed at least every HeadInterval plus
// MinGap. When SignHead refuses (an inconsistent tree, a signer that
// does not cover the time), the candidate is dropped and the error
// logged: the server serves only heads it still stands behind (GET
// /gomail/log/head then answers with the newest published head). An
// *translog.InvalidEntriesError is an alert: the head is used and the
// indices are logged.
//
// Publication: whenever a POST /cosign added a cosignature to the
// candidate, the candidate is passed to Operator.PublishHead, which
// writes heads/<size>.sig once the quorum of witnesses.rec is reached
// (translog.ErrWitness before that is no error). A body that adds no
// line (a replay, also below the quorum) does not call PublishHead
// (task 25 C). Tick retries a publication that failed or is still below
// the quorum, at most once per call and before it calls SignHead (task
// 25 C2): when the publication of the merge that reached the quorum
// failed and the same Tick replaces the candidate (a grown size after
// MinGap) or drops it (SignHead refuses), the head with the quorum gets
// this one more try first; a new candidate has no cosignatures yet. Only
// when that try fails as well is the head not published; the witnesses
// then cosign the next candidate, once SignHead yields one.
//
// # HTTP (package witness, "Protocol")
//
//	GET  /gomail/log/head         the candidate, else the newest published head; 404 without either
//	GET  /gomail/log/consistency  from, to: decimal without sign or leading zeros, exactly these two
//	                              parameters once each, 1 <= from <= to <= translog.MaxTreeSize (400);
//	                              to above the size of the head GET /head serves: 404;
//	                              200 with witness.FormatProof(ConsistencyProof(from, to))
//	POST /gomail/log/cosign       text/plain; charset=utf-8, checked before the body is read (400);
//	                              body at most translog.MaxHeadNote bytes, for a log with a
//	                              hybrid pin (Config.Hybrid) translog.MaxHeadNoteHybrid (413, a
//	                              declared length above it before the body is read); read in full, then verified
//	                              in a slot of MaxVerifying: none free within SlotWait 503;
//	                              opened with the log key, witnesses.rec and the
//	                              logged ingest keys of the committed tree (Operator.LogKeys):
//	                              a known line that does not verify 403; malformed, no strict head
//	                              text, not exactly one log signature or no witness cosignature left
//	                              after dropping unknown lines 400; the text of the candidate with
//	                              a line of the configured log key: merged, 200; the text of the
//	                              newest published head: merged into it (PublishHead, which keeps
//	                              only the log line of the generation covering the head time) when
//	                              the body brings a cosignature the stored head lacks, else left
//	                              as it is, 200 either way; anything else 409
//	any other method              405 with Allow; any other path 404; both with Connection: close
//
// GET /head and /consistency that have to open the newest published head
// (no candidate) take a slot of MaxVerifying as well, only while
// Operator.Head runs, and answer 503 when none is free within SlotWait.
// A 503 is no status of the protocol in package witness; the witness
// treats it like every other unexpected status (ErrProtocol, logged) and
// tries again in its next round.
//
// Slot after the body (task 24 D, rework of the review): POST /cosign
// takes its slot only once the body is read, for the verification
// alone. Task 24 D first had it taken before the body and answered 503
// unread; then MaxVerifying clients that send the headers with
// Content-Length: MaxHeadNote and never the body each held a slot until
// ReadTimeout and reconnected at once: every witness got 503, no head
// was published, and after HeadInterval every client stopped with
// ErrStale. Now a slow body holds only its own connection and goroutine,
// as on any HTTP server (no limit of connections, below), and a slot is
// held for the CPU time of note.Open and the merge only. The price: the
// bodies read at once are bounded by the connections, not by
// MaxVerifying (each at most translog.MaxHeadNote bytes, or
// translog.MaxHeadNoteHybrid for a log with a hybrid pin, and for at most
// ReadTimeout). A request that finds every slot taken waits up to
// SlotWait (or until the client goes away) before it answers 503, so
// that a short burst does not turn the witnesses away.
//
// GET /head and /consistency read the newest published head with
// Operator.Head, which opens it line by line (task 11b finding 5): an
// invalid witness line written into heads/ by someone with write access
// to log/ is dropped from the served note instead of making the head
// unreadable (500). A file without a valid log line stays 500.
//
// After an ingest rotation (task 11b finding 7) the server signs with
// the new generation; a witness that fetched the newest published head,
// still signed by the generation before, posts that log line with its
// cosignature. The body opens with the logged keys of the committed tree
// and PublishHead requires the generation that covers the head time, as
// for every head.
//
// Recorded readings (task 11b, no change):
//   - /cosign accepts several valid witness cosignatures in one body and
//     merges all of them; the witness program sends exactly two lines
//     (log and its own), but the server does not require that: every
//     line is verified on its own and only verified lines are kept, so
//     the milder reading admits nothing unverified.
//   - The HTTP server has timeouts and size limits and bounds the
//     requests that verify signatures at once (MaxVerifying), but has no
//     limit on the number of connections and no rate per source (10.2:
//     required before production). A client that sends a body slowly
//     holds a connection for up to ReadTimeout, no slot; many of them
//     exhaust connections or memory of the process, which only a limit
//     of connections per source prevents (not part of this package).
//     Every body that gets a slot costs a read of the committed tree
//     (Operator.LogKeys, one at a time under the lock of the log) before
//     note.Open, garbage of the right content type included. Every older
//     valid note with at least one witness line (an earlier candidate's,
//     public via GET /head while it was the candidate) costs
//     Operator.Head under the lock of the server as well and is answered
//     409 (task 25 C2, no change). Valid public bodies (the candidate's or
//     the published head's own note, before and after the quorum) cost
//     the read of the committed tree and a verification each, the
//     published head's note also Operator.Head under the lock of the
//     server; they merge nothing new, call no PublishHead (task 25 C,
//     before it the candidate's note below the quorum did, under the lock
//     of the log, with a log line each) and write nothing.
//
// Responses are text/plain; charset=utf-8; error bodies are one line of
// ASCII without data from the request. Every answer to a request whose
// body the handler does not read carries Connection: close (404, 405,
// 400 and 413 before the body, a GET with a body): without it net/http
// reads up to 256 KiB of the unread body before it sends the answer, so
// an announced and unsent body would delay it until ReadTimeout. Bodies
// of POST are read at most up to their limit; NewHTTPServer sets
// timeouts for headers, bodies, responses and idle connections and a
// header limit. Log lines carry the path, the status, sizes and the
// first four bytes of a root hash in hex only, never a body, a query or
// an address.
package loghttp

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/tim-riep/go-mail/internal/translog"
	"github.com/tim-riep/go-mail/internal/witness"
)

// DefaultMinGap is the shortest time between two calls of SignHead
// (translog doc.go: "whenever the committed size has grown since the last
// candidate, at most once a minute").
const DefaultMinGap = time.Minute

// Timeouts and limits of NewHTTPServer.
const (
	ReadHeaderTimeout = 10 * time.Second
	ReadTimeout       = 30 * time.Second
	WriteTimeout      = 30 * time.Second
	IdleTimeout       = 60 * time.Second
	MaxHeaderBytes    = 8 << 10
)

// MaxVerifying is the number of requests that may verify signatures at
// the same time: POST /cosign from after its body is read until the
// answer, and GET /head or /consistency while Operator.Head opens the
// newest published head. Every legitimate client is one of at most
// witness.MaxWitnesses witnesses with one request in flight, so a full
// set of witnesses never waits for each other. The bound is on CPU:
// note.Open of a POST body (with the keys of Operator.LogKeys) runs
// without a lock and in parallel, up to MaxVerifying at once; the merge,
// PublishHead and Operator.Head run one at a time under the locks of the
// server and of the operator log. A request that finds no slot waits up
// to SlotWait and then answers 503.
const MaxVerifying = witness.MaxWitnesses

// SlotWait is the longest time a request waits for a slot of
// MaxVerifying before it answers 503 (task 25 C: 5 s, before 1 s).
//
// Waiters are served in the order they came (blocked senders on a
// channel), and every request in the queue holds its own connection, so
// a witness waits behind at most as many requests as there are open
// connections, each for the time of one verification (the merge and
// Operator.Head one at a time under the lock of the server). One request
// per connection holds because the server speaks HTTP/1.1 only (the
// server of NewHTTPServer serves without TLS and enables no h2c, see
// http.Server.Protocols). Behind a proxy that multiplexes the requests
// of its clients (HTTP/2 on the client side), one client connection
// carries many requests, each on a connection of its own from the
// proxy: a limit of connections per source then has to count requests,
// not client connections.
//
// A witness gets its slot when the queue drains within SlotWait: the
// longer wait lets a witness through five times as many connections
// that flood the server with valid public bodies (measured with the
// flood test of the review of task 24 D2, 6000 and 9000 connections
// posting the published head's note or asking GET /head without
// candidate: with 1 s a quarter to three quarters of the witness rounds
// got 503, with 5 s every round got through, after 1.6 s to 3.4 s in the
// median).
//
// The times add up. A request reads its body within ReadTimeout and then
// waits up to SlotWait, so it lives up to about ReadTimeout + SlotWait,
// and a waiting request holds its connection and its body (at most
// translog.MaxHeadNote, or translog.MaxHeadNoteHybrid with Config.Hybrid)
// up to SlotWait longer than a slow body alone.
// net/http sets the write deadline (WriteTimeout) once the headers are
// read, so the time of the body plus SlotWait (plus the verification)
// has to stay below WriteTimeout, else the answer is not written: a body
// that takes most of ReadTimeout and then waits the full SlotWait gets
// no answer. A witness sends its small body at once; SlotWait below
// WriteTimeout and below witness.RequestTimeout (30 s each, the latter
// the witness's limit for the whole request) leaves its answer, also a
// 503 at the end of the wait, the time to be written and to arrive.
const SlotWait = 5 * time.Second

// ErrConfig reports an unusable configuration.
var ErrConfig = errors.New("loghttp: invalid configuration")

// Config configures the log side of the server.
type Config struct {
	// Log is the server's operator log (Options.Origin, Witnesses and
	// MinWitnesses set).
	Log translog.Operator
	// Signer is the log key (translog.NewLogSigner with the ingest key of
	// the generation that covers the time, Q4); LogKey is its verifier
	// (translog.NewLogVerifier of the same key; for a hybrid ingest key
	// translog.NewHybridLogSigner and translog.NewHybridLogVerifier).
	Signer note.Signer
	LogKey note.Verifier
	// Hybrid is the form of the log, a statement of the configuration of
	// its own (version 1.5, PLAN 17 "Umsetzung", PLAN 3.8 last paragraph):
	// true for a log with a hybrid pin, whose LogKey, Signer and Witnesses
	// are hybrid. The form of LogKey is never taken from its Go type or
	// from the length of a key or signature. New refuses a Hybrid that
	// differs from the form of Log (translog.Operator.Hybrid). It gives
	// the limit of a POST /cosign body: translog.MaxHeadNoteHybrid when
	// set, translog.MaxHeadNote otherwise (Entwurf 2.14). The zero value
	// is the form of every log before version 1.5.
	Hybrid bool
	// Witnesses are the verifiers of witnesses.rec (the same as
	// Options.Witnesses of Log): only their cosignatures are merged.
	Witnesses []note.Verifier
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// HeadInterval is the longest time between two signed heads; 0 means
	// translog.HeadInterval, which is also the largest value allowed.
	HeadInterval time.Duration
	// MinGap is the shortest time between two calls of SignHead; 0 means
	// DefaultMinGap. It must not exceed HeadInterval.
	MinGap time.Duration
	// Logger receives paths, status codes, sizes and hash prefixes only.
	Logger *slog.Logger
}

// Server holds the candidate and serves the protocol. Its methods may be
// called concurrently.
type Server struct {
	cfg   Config
	log   *slog.Logger
	now   func() time.Time
	known note.Verifiers
	// slots holds one token per request that verifies signatures
	// (MaxVerifying); wait is SlotWait, shorter in tests.
	slots chan struct{}
	wait  time.Duration

	mu      sync.Mutex
	cand    *candidate
	lastTry time.Time // last call of SignHead, zero before the first
}

// candidate is the newest signed head with the cosignatures merged.
type candidate struct {
	head     translog.Head // without Sigs and Note
	text     string
	logSig   note.Signature
	cos      []note.Signature
	note     []byte
	signedAt time.Time
	// published is the number of cosignatures at the last successful
	// PublishHead, -1 before.
	published int
}

// New checks the configuration and returns a server without candidate.
func New(cfg Config) (*Server, error) {
	if cfg.Log == nil || cfg.Signer == nil || cfg.LogKey == nil {
		return nil, fmt.Errorf("%w: log, signer and log key are required", ErrConfig)
	}
	if cfg.Signer.Name() != translog.LogSignerName || cfg.LogKey.Name() != translog.LogSignerName || cfg.LogKey.KeyHash() != cfg.Signer.KeyHash() {
		return nil, fmt.Errorf("%w: signer and log key do not belong together", ErrConfig)
	}
	if cfg.Hybrid != cfg.Log.Hybrid() {
		return nil, fmt.Errorf("%w: the form of the configuration is not that of the log", ErrConfig)
	}
	if len(cfg.Witnesses) == 0 || len(cfg.Witnesses) > witness.MaxWitnesses {
		return nil, fmt.Errorf("%w: %d witnesses", ErrConfig, len(cfg.Witnesses))
	}
	for _, w := range cfg.Witnesses {
		if w == nil || w.Name() == translog.LogSignerName {
			return nil, fmt.Errorf("%w: invalid witness", ErrConfig)
		}
	}
	if cfg.HeadInterval == 0 {
		cfg.HeadInterval = translog.HeadInterval
	}
	if cfg.MinGap == 0 {
		cfg.MinGap = DefaultMinGap
	}
	if cfg.HeadInterval < 0 || cfg.HeadInterval > translog.HeadInterval || cfg.MinGap < 0 || cfg.MinGap > cfg.HeadInterval {
		return nil, fmt.Errorf("%w: head interval at most %v, at least the minimum gap", ErrConfig, translog.HeadInterval)
	}
	s := &Server{cfg: cfg, log: cfg.Logger, now: cfg.Now, slots: make(chan struct{}, MaxVerifying), wait: SlotWait}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if s.now == nil {
		s.now = time.Now
	}
	s.known = note.VerifierList(append([]note.Verifier{cfg.LogKey}, cfg.Witnesses...)...)
	return s, nil
}

// hashPrefix is the first four bytes of a root hash in hex, for logs.
func hashPrefix(h tlog.Hash) string { return hex.EncodeToString(h[:4]) }

// Tick runs one step of the cadence (package comment): a publication of
// the candidate when cosignatures were merged since the last one, then
// SignHead when MinGap has passed since the last call, and a new
// candidate when the size grew or HeadInterval passed. The publication
// comes first: sign may replace or drop the candidate, and a new one has
// no cosignatures to publish (task 25 C2).
func (s *Server) Tick() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.publish()
	now := s.now()
	if s.lastTry.IsZero() || now.Sub(s.lastTry) >= s.cfg.MinGap || now.Before(s.lastTry) {
		s.lastTry = now
		s.sign(now)
	}
}

// sign calls SignHead and adopts the head when it is due.
func (s *Server) sign(now time.Time) {
	h, err := s.cfg.Log.SignHead(s.cfg.Signer, now)
	var inv *translog.InvalidEntriesError
	if h != nil && errors.As(err, &inv) {
		idx := make([]string, 0, len(inv.Entries))
		for i, x := range inv.Entries {
			if i == 16 {
				idx = append(idx, "...")
				break
			}
			idx = append(idx, strconv.FormatInt(x.Index, 10)+":"+x.Class)
		}
		s.log.Error("invalid entries in the log (written past Append); the head covers them, every audit skips them",
			"count", len(inv.Entries), "entries", strings.Join(idx, ","))
		err = nil
	}
	if err != nil || h == nil {
		if s.cand != nil {
			s.log.Error("signing refused; candidate dropped", "reason", reason(err), "size", s.cand.head.Size)
		} else {
			s.log.Error("signing refused", "reason", reason(err))
		}
		s.cand = nil
		return
	}
	c := s.cand
	if c != nil && h.Size == c.head.Size && now.Sub(c.signedAt) < s.cfg.HeadInterval && !now.Before(c.signedAt) {
		return // neither grown nor due
	}
	if len(h.Sigs) != 1 {
		s.log.Error("signed head without exactly one log signature")
		s.cand = nil
		return
	}
	text, err := h.Text()
	if err != nil {
		s.cand = nil
		return
	}
	s.cand = &candidate{head: translog.Head{Origin: h.Origin, Size: h.Size, Hash: h.Hash, Time: h.Time},
		text: string(text), logSig: h.Sigs[0], note: append([]byte(nil), h.Note...), signedAt: now, published: -1}
	s.log.Info("head signed", "size", h.Size, "hash", hashPrefix(h.Hash))
}

// publish passes the candidate to PublishHead when cosignatures were
// merged since the last publication. Called with s.mu held.
func (s *Server) publish() {
	c := s.cand
	if c == nil || len(c.cos) == 0 || len(c.cos) == c.published {
		return
	}
	h := c.head
	h.Note = c.note
	err := s.cfg.Log.PublishHead(&h)
	switch {
	case err == nil:
		c.published = len(c.cos)
		s.log.Info("head published", "size", h.Size, "hash", hashPrefix(h.Hash), "cosignatures", len(c.cos))
	case errors.Is(err, translog.ErrWitness):
		s.log.Info("waiting for cosignatures", "size", h.Size, "cosignatures", len(c.cos))
	default:
		s.log.Error("publication refused", "size", h.Size, "reason", reason(err))
	}
}

// merge adds cosignatures to c (one line per key) and rebuilds its note;
// added reports whether a line was new. The lines are collected in a
// copy and taken over together with the note only when note.Sign
// succeeds, so that a failure leaves c.cos and c.note as they were (task
// 25 C2).
func (c *candidate) merge(cos []note.Signature) (added bool, err error) {
	all := slices.Clip(c.cos)
	for _, n := range cos {
		dup := false
		for _, o := range all {
			dup = dup || (o.Name == n.Name && o.Hash == n.Hash)
		}
		if !dup {
			all = append(all, n)
		}
	}
	if len(all) == len(c.cos) {
		return false, nil
	}
	msg, err := note.Sign(&note.Note{Text: c.text, Sigs: append([]note.Signature{c.logSig}, all...)})
	if err != nil {
		return false, err
	}
	c.cos, c.note = all, msg
	return true, nil
}

// Candidate returns a copy of the candidate as a signed head, nil
// without one.
func (s *Server) Candidate() *translog.Head {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cand == nil {
		return nil
	}
	h := s.cand.head
	h.Note = append([]byte(nil), s.cand.note...)
	h.Sigs = append([]note.Signature{s.cand.logSig}, s.cand.cos...)
	return &h
}

// Run calls Tick at once and then every MinGap until ctx ends.
func (s *Server) Run(ctx context.Context) {
	t := time.NewTicker(s.cfg.MinGap)
	defer t.Stop()
	for {
		s.Tick()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// NewHTTPServer returns an http.Server for the handler with the timeouts
// and limits of this package. The standard library's own error log is
// discarded: it would carry remote addresses and request details.
func NewHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: ReadHeaderTimeout,
		ReadTimeout:       ReadTimeout,
		WriteTimeout:      WriteTimeout,
		IdleTimeout:       IdleTimeout,
		MaxHeaderBytes:    MaxHeaderBytes,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
}

// reason returns the text of the error variable of translog err wraps,
// never a wrapped foreign text.
func reason(err error) string {
	for _, e := range []error{translog.ErrConsistency, translog.ErrHead, translog.ErrWitness, translog.ErrNotInLog,
		translog.ErrStale, translog.ErrPin, translog.ErrEntry, translog.ErrIO} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	return "unexpected error"
}

// reply writes a text/plain response.
func reply(w http.ResponseWriter, code int, body []byte) {
	w.Header().Set("Content-Type", witness.ContentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	w.Write(body)
}

// ServeHTTP serves the protocol (package comment).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var code int
	var attrs []any
	switch r.URL.Path {
	case witness.PathHead:
		code, attrs = s.method(w, r, http.MethodGet, s.serveHead)
	case witness.PathConsistency:
		code, attrs = s.method(w, r, http.MethodGet, s.serveConsistency)
	case witness.PathCosign:
		code, attrs = s.method(w, r, http.MethodPost, s.serveCosign)
	default:
		code = http.StatusNotFound
		w.Header().Set("Connection", "close")
		reply(w, code, []byte("not found\n"))
		s.log.Info("request", "path", "other", "status", code)
		return
	}
	s.log.Info("request", append([]any{"path", r.URL.Path, "status", code}, attrs...)...)
}

func (s *Server) method(w http.ResponseWriter, r *http.Request, m string, fn func(http.ResponseWriter, *http.Request) (int, []any)) (int, []any) {
	if r.Method != m {
		w.Header().Set("Allow", m)
		w.Header().Set("Connection", "close")
		reply(w, http.StatusMethodNotAllowed, []byte("method not allowed\n"))
		return http.StatusMethodNotAllowed, nil
	}
	if m == http.MethodGet && r.ContentLength != 0 {
		// A GET does not read its body (package comment).
		w.Header().Set("Connection", "close")
	}
	return fn(w, r)
}

// acquire takes a slot for a request that verifies signatures, waiting
// up to SlotWait for one; false when none came free in that time or ctx
// ended. A true result is paired with release.
func (s *Server) acquire(ctx context.Context) bool {
	select {
	case s.slots <- struct{}{}:
		return true
	default:
	}
	t := time.NewTimer(s.wait)
	defer t.Stop()
	select {
	case s.slots <- struct{}{}:
		return true
	case <-t.C:
		return false
	case <-ctx.Done():
		return false
	}
}

func (s *Server) release() { <-s.slots }

// errBusy reports that all MaxVerifying slots are taken (503).
var errBusy = errors.New("loghttp: busy")

// busy answers 503 to a request that found no slot, with Connection:
// close: a busy server sheds the connection.
func busy(w http.ResponseWriter) (int, []any) {
	w.Header().Set("Connection", "close")
	reply(w, http.StatusServiceUnavailable, []byte("busy\n"))
	return http.StatusServiceUnavailable, nil
}

// current returns the head GET /head serves: the candidate's note, else
// the newest published head. ok is false without either; err reports a
// published head that cannot be read, errBusy that no slot was free to
// open it.
func (s *Server) current(ctx context.Context) (size int64, msg []byte, ok bool, err error) {
	s.mu.Lock()
	if c := s.cand; c != nil {
		size, msg = c.head.Size, append([]byte(nil), c.note...)
		s.mu.Unlock()
		return size, msg, true, nil
	}
	s.mu.Unlock()
	if !s.acquire(ctx) {
		return 0, nil, false, errBusy
	}
	defer s.release()
	h, err := s.cfg.Log.Head()
	if errors.Is(err, translog.ErrStale) {
		return 0, nil, false, nil
	}
	if err != nil {
		return 0, nil, false, err
	}
	return h.Size, h.Note, true, nil
}

func (s *Server) serveHead(w http.ResponseWriter, r *http.Request) (int, []any) {
	size, msg, ok, err := s.current(r.Context())
	switch {
	case errors.Is(err, errBusy):
		return busy(w)
	case err != nil:
		reply(w, http.StatusInternalServerError, []byte("internal error\n"))
		return http.StatusInternalServerError, []any{"reason", reason(err)}
	case !ok:
		reply(w, http.StatusNotFound, []byte("no head yet\n"))
		return http.StatusNotFound, nil
	}
	reply(w, http.StatusOK, msg)
	return http.StatusOK, []any{"size", size}
}

// decimal parses a size of the protocol: no sign, no leading zeros.
func decimal(v string) (int64, bool) {
	if v == "" || len(v) > 19 || (len(v) > 1 && v[0] == '0') {
		return 0, false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(v, 10, 64)
	return n, err == nil
}

func (s *Server) serveConsistency(w http.ResponseWriter, r *http.Request) (int, []any) {
	q := r.URL.Query()
	fs, ts := q["from"], q["to"]
	var from, to int64
	ok := len(q) == 2 && len(fs) == 1 && len(ts) == 1
	if ok {
		var ok1, ok2 bool
		from, ok1 = decimal(fs[0])
		to, ok2 = decimal(ts[0])
		ok = ok1 && ok2 && from >= 1 && from <= to && to <= translog.MaxTreeSize
	}
	if !ok {
		reply(w, http.StatusBadRequest, []byte("malformed request\n"))
		return http.StatusBadRequest, nil
	}
	size, _, have, err := s.current(r.Context())
	if errors.Is(err, errBusy) {
		return busy(w)
	}
	if err != nil {
		reply(w, http.StatusInternalServerError, []byte("internal error\n"))
		return http.StatusInternalServerError, []any{"reason", reason(err)}
	}
	if !have || to > size {
		reply(w, http.StatusNotFound, []byte("beyond the head\n"))
		return http.StatusNotFound, []any{"from", from, "to", to}
	}
	p, err := s.cfg.Log.ConsistencyProof(from, to)
	if err != nil {
		reply(w, http.StatusInternalServerError, []byte("internal error\n"))
		return http.StatusInternalServerError, []any{"from", from, "to", to, "reason", reason(err)}
	}
	reply(w, http.StatusOK, witness.FormatProof(p))
	return http.StatusOK, []any{"from", from, "to", to}
}

// textPlain reports whether a Content-Type header is text/plain with
// charset utf-8 (witness.ContentType, case-insensitive).
func textPlain(v string) bool {
	mt, params, err := mime.ParseMediaType(v)
	return err == nil && mt == "text/plain" && len(params) == 1 && strings.EqualFold(params["charset"], "utf-8")
}

// serveCosign checks the headers, reads the body and only then takes a
// slot for the verification (package comment, "Slot after the body"): a
// wrong type or a declared length above the limit is answered without
// the handler reading a byte of the body. These answers carry
// Connection: close: without it net/http reads up to 256 KiB of the
// unread body before it sends the answer, to reuse the connection.
// After the answer net/http still discards up to that much of the body
// before it closes the connection (at most ReadTimeout); that is outside
// the handler.
func (s *Server) serveCosign(w http.ResponseWriter, r *http.Request) (int, []any) {
	if !textPlain(r.Header.Get("Content-Type")) {
		w.Header().Set("Connection", "close")
		reply(w, http.StatusBadRequest, []byte("content type\n"))
		return http.StatusBadRequest, nil
	}
	// The limit follows from the form of the configuration (Config.Hybrid),
	// never from the size of the body.
	limit := int64(translog.MaxHeadNoteFor(s.cfg.Hybrid))
	if r.ContentLength > limit {
		w.Header().Set("Connection", "close")
		reply(w, http.StatusRequestEntityTooLarge, []byte("request too large\n"))
		return http.StatusRequestEntityTooLarge, nil
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			reply(w, http.StatusRequestEntityTooLarge, []byte("request too large\n"))
			return http.StatusRequestEntityTooLarge, nil
		}
		reply(w, http.StatusBadRequest, []byte("malformed request\n"))
		return http.StatusBadRequest, nil
	}
	if !s.acquire(r.Context()) {
		return busy(w)
	}
	defer s.release()
	code, msg, attrs := s.cosign(body)
	reply(w, code, []byte(msg))
	return code, attrs
}

// cosignKnown returns the verifiers a POST /cosign body is opened with:
// the log key, the witnesses and the log key of every valid ingest
// certificate of the committed tree (Operator.LogKeys, task 11b finding
// 7), so that a body for the published head signed by the generation
// before an ingest rotation opens. A log key with the key hash of one
// already listed is left out (note.VerifierList refuses ambiguous
// keys); when LogKeys fails, the configured keys alone are used.
func (s *Server) cosignKnown() note.Verifiers {
	ks, err := s.cfg.Log.LogKeys()
	if err != nil || len(ks) == 0 {
		return s.known
	}
	vs := append([]note.Verifier{s.cfg.LogKey}, s.cfg.Witnesses...)
	for _, k := range ks {
		dup := k.Verifier == nil
		for _, v := range vs {
			dup = dup || (v.Name() == k.Verifier.Name() && v.KeyHash() == k.Verifier.KeyHash())
		}
		if !dup {
			vs = append(vs, k.Verifier)
		}
	}
	return note.VerifierList(vs...)
}

// brings reports whether cos holds a line of a key that has none in
// have (the same rule as candidate.merge: one line per key).
func brings(have, cos []note.Signature) bool {
	for _, n := range cos {
		found := false
		for _, o := range have {
			found = found || (o.Name == n.Name && o.Hash == n.Hash)
		}
		if !found {
			return true
		}
	}
	return false
}

// cosign merges the cosignatures of a POST body (package comment) and
// returns the status, the response body and log attributes.
func (s *Server) cosign(body []byte) (int, string, []any) {
	n, err := note.Open(body, s.cosignKnown())
	if err != nil {
		var invalid *note.InvalidSignatureError
		if errors.As(err, &invalid) {
			return http.StatusForbidden, "invalid signature\n", nil
		}
		return http.StatusBadRequest, "malformed head\n", nil
	}
	h, err := translog.ParseHeadText([]byte(n.Text))
	if err != nil {
		return http.StatusBadRequest, "malformed head\n", nil
	}
	attrs := []any{"size", h.Size, "hash", hashPrefix(h.Hash)}
	var logSigs, cos []note.Signature
	for _, sg := range n.Sigs {
		raw, err := base64.StdEncoding.DecodeString(sg.Base64)
		if err != nil {
			return http.StatusBadRequest, "malformed head\n", attrs
		}
		sg.Base64 = base64.StdEncoding.EncodeToString(raw)
		if sg.Name == translog.LogSignerName {
			logSigs = append(logSigs, sg)
		} else {
			cos = append(cos, sg)
		}
	}
	if len(logSigs) != 1 || len(cos) == 0 {
		return http.StatusBadRequest, "nothing to merge\n", attrs
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// The candidate carries the signature of the configured log key; a
	// body for it with another generation's line is not merged.
	if c := s.cand; c != nil && c.text == n.Text && logSigs[0].Hash == s.cfg.LogKey.KeyHash() {
		added, err := c.merge(cos)
		if err != nil {
			return http.StatusInternalServerError, "internal error\n", attrs
		}
		// Only a new line is passed on: a replay of the candidate's own
		// note (public, GET /head) below the quorum would otherwise call
		// PublishHead, under the lock of the log, every time (task 25 C).
		// A publication that failed is retried by Tick.
		if added {
			s.publish()
		}
		return http.StatusOK, "stored\n", append(attrs, "cosignatures", len(c.cos))
	}
	// The newest published head (a witness that fetched it while the
	// server had no candidate): PublishHead merges and keeps the lines
	// of the stored head; it keeps only a log line of the generation
	// that covers the head time, which after an ingest rotation is not
	// the configured key. A body that brings no cosignature the stored
	// head lacks (its own note, public) is answered without a write.
	pub, err := s.cfg.Log.Head()
	if err == nil {
		if text, terr := pub.Text(); terr == nil && string(text) == n.Text {
			if !brings(pub.Sigs, cos) {
				return http.StatusOK, "stored\n", append(attrs, "unchanged", true)
			}
			ph := *h
			ph.Note = body
			if err := s.cfg.Log.PublishHead(&ph); err != nil {
				return http.StatusInternalServerError, "internal error\n", append(attrs, "reason", reason(err))
			}
			return http.StatusOK, "stored\n", attrs
		}
	}
	return http.StatusConflict, "not the candidate\n", attrs
}
