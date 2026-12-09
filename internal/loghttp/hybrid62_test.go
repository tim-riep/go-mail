package loghttp

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/store"
	"github.com/tim-riep/go-mail/internal/translog"
	"github.com/tim-riep/go-mail/internal/witness"
)

// Task 62 (P6): the log side of a log with a hybrid pin. Hybrid
// witnesses cosign over HTTP, the head with the quorum is published and
// accepted by a client of the pin; the limit of a POST /cosign body
// follows from Config.Hybrid, which must equal the form of the operator
// log.

// newHybridWit makes a hybrid witness key file (witness.KeygenHybrid
// from fixed seeds), its hybrid verifier and its public key.
func newHybridWit(t testing.TB, dir string, i int) (*wit, *keys.HybridPublicKey) {
	t.Helper()
	name := "witness-h" + string(rune('a'+i))
	kf := filepath.Join(dir, name+".key")
	a := sha256.Sum256([]byte("loghttp 62 ed25519 " + name))
	b := sha256.Sum256([]byte("loghttp 62 mldsa65 " + name))
	vkey, err := witness.KeygenHybrid(name, kf, bytes.NewReader(append(a[:], b[:]...)))
	if err != nil {
		t.Fatal(err)
	}
	n, pub, err := witness.ParseHybridVerifierKey(vkey)
	if err != nil || n != name {
		t.Fatalf("verifier key: %v", err)
	}
	v, err := translog.NewHybridWitnessVerifier(name, pub)
	if err != nil {
		t.Fatal(err)
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), b[:])
	if err != nil {
		t.Fatal(err)
	}
	priv := &keys.HybridPrivateKey{Ed25519: ed25519.NewKeyFromSeed(a[:]), MLDSA: ml}
	if !priv.Public().Equal(pub) {
		t.Fatal("seeds of the key file")
	}
	return &wit{name: name, keyFile: kf, verifier: v, pub: pub.Ed25519, hpriv: priv}, pub
}

// hybridSigner is the hybrid note signer of a hybrid witness.
func hybridSigner(t testing.TB, w *wit) note.Signer {
	t.Helper()
	s, err := translog.NewHybridWitnessSigner(w.name, w.hpriv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// edPartSigner signs with the Ed25519 part of a hybrid witness key under
// the witness's name (algorithm byte 1).
func edPartSigner(t testing.TB, w *wit) note.Signer {
	t.Helper()
	vkey, err := note.NewEd25519VerifierKey(w.name, w.pub)
	if err != nil {
		t.Fatal(err)
	}
	hash := strings.SplitN(vkey, "+", 3)[1]
	skey := "PRIVATE+KEY+" + w.name + "+" + hash + "+" + base64.StdEncoding.EncodeToString(append([]byte{1}, w.hpriv.Ed25519.Seed()...))
	s, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// newHybridEnv is newEnvSeed for a platform with hybrid identity,
// ingest and admin keys and n hybrid witnesses in witnesses.rec.
func newHybridEnv(t testing.TB, n, min int) *env {
	t.Helper()
	seed, err := keys.NewSeed(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	st, err := store.Init(filepath.Join(dir, "data"))
	if err != nil {
		t.Fatal(err)
	}
	p := keys.DerivePlatform(seed)
	e := &env{t: t, dir: dir, st: st, plat: p, min: min, clk: &clock{t: time.UnixMilli(t0)}, logs: &logBuf{}}
	hid, err := p.HybridIdentityKey(1)
	if err != nil {
		t.Fatal(err)
	}
	hing, err := p.HybridIngestKey(1)
	if err != nil {
		t.Fatal(err)
	}
	if e.hadmin, err = p.HybridAdminKey(1); err != nil {
		t.Fatal(err)
	}
	e.hid = hid
	e.identity, e.ingest, e.admin = hid.Ed25519, hing.Ed25519, e.hadmin.Ed25519
	if e.signer, err = translog.NewHybridLogSigner(hing); err != nil {
		t.Fatal(err)
	}
	if e.logKey, err = translog.NewHybridLogVerifier(hing.Public()); err != nil {
		t.Fatal(err)
	}
	if e.logVKey, err = witness.HybridVerifierKey(translog.LogSignerName, hing.Public()); err != nil {
		t.Fatal(err)
	}
	list := witness.Witnesses{Min: min}
	for i := 0; i < n; i++ {
		w, pub := newHybridWit(t, dir, i)
		w.state = filepath.Join(dir, "state-"+w.name)
		e.ws = append(e.ws, w)
		list.List = append(list.List, witness.Key{Name: w.name, Pub: pub.Ed25519, PubMLDSA: pub.MLDSA})
	}
	wr, err := list.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WritePlatformFile("witnesses.rec", wr); err != nil {
		t.Fatal(err)
	}
	e.op = e.openOp()
	for _, c := range []struct {
		name string
		role keys.Role
		key  *keys.HybridPrivateKey
	}{{"admin-1.cert", keys.RoleAdmin, e.hadmin}, {"ingest-1.cert", keys.RoleIngest, hing}} {
		cert, err := keys.NewHybridPlatformCert(hid, 1, c.role, 1, c.key.Public(), t0-24*3600*1000)
		if err != nil {
			t.Fatal(err)
		}
		data, err := cert.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if err := st.WritePlatformFile(c.name, data); err != nil {
			t.Fatal(err)
		}
		if _, err := e.op.Append(translog.KindPlatform, data); err != nil {
			t.Fatal(err)
		}
	}
	if e.mbx, err = store.NewID(nil); err != nil {
		t.Fatal(err)
	}
	e.start()
	return e
}

// TestHybridEndToEnd: four hybrid witnesses poll a log with a hybrid pin
// over HTTP; the head is published after the fourth hybrid cosignature,
// carries five hybrid lines and is accepted by a client of the pin. The
// last witness fetches a candidate above MaxHeadNote (GET /head) and
// posts a body above it; the log grows and the next head is published
// as well.
func TestHybridEndToEnd(t *testing.T) {
	e := newHybridEnv(t, 4, 4)
	e.srv.Tick()
	size, _ := e.tree()
	c := e.srv.Candidate()
	if c == nil || c.Size != size {
		t.Fatal("no candidate")
	}
	for i := 0; i < 3; i++ {
		if err := e.poll(i); err != nil {
			t.Fatal(err)
		}
	}
	if e.headFile(size) != nil {
		t.Fatal("published with three of four")
	}
	if n := len(e.srv.Candidate().Note); n <= translog.MaxHeadNote {
		t.Fatalf("candidate of %d bytes", n)
	}
	if err := e.poll(3); err != nil {
		t.Fatal(err)
	}
	pub := e.headFile(size)
	h, err := e.openHead(pub)
	if err != nil || len(h.Sigs) != 5 {
		t.Fatalf("published head: %v", err)
	}
	if _, err := translog.OpenHead(pub, note.VerifierList(append([]note.Verifier{e.logKey}, e.verifiers()...)...)); !errors.Is(err, translog.ErrHead) {
		t.Fatalf("head of %d bytes under the Ed25519 limit: %v", len(pub), err)
	}
	cl, err := translog.Open(translog.Options{Store: e.st, Verifier: e.verifier(), IndexFile: filepath.Join(t.TempDir(), "index.json")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Refresh(e.clk.Now()); err != nil {
		t.Fatalf("client: %v", err)
	}
	e.grow(2)
	e.clk.add(time.Minute)
	e.srv.Tick()
	if e.srv.Candidate().Size != size+2 {
		t.Fatal("growth")
	}
	for i := range e.ws {
		if err := e.poll(i); err != nil {
			t.Fatal(err)
		}
	}
	if e.headFile(size+2) == nil {
		t.Fatal("grown head not published")
	}
	if _, err := cl.Refresh(e.clk.Now()); err != nil {
		t.Fatalf("client after growth: %v", err)
	}
}

// TestHybridConfigForm: New refuses a Config.Hybrid that differs from
// the form of the operator log, in both directions (ErrConfig).
func TestHybridConfigForm(t *testing.T) {
	h := newHybridEnv(t, 1, 1)
	c := h.config()
	if !c.Hybrid {
		t.Fatal("hybrid config")
	}
	c.Hybrid = false
	if _, err := New(c); !errors.Is(err, ErrConfig) {
		t.Fatalf("hybrid log, Config.Hybrid false: %v", err)
	}
	e := newEnv(t, 1, 1)
	c = e.config()
	c.Hybrid = true
	if _, err := New(c); !errors.Is(err, ErrConfig) {
		t.Fatalf("Ed25519 log, Config.Hybrid true: %v", err)
	}
}

// TestHybridCosignLimit: a POST /cosign body above MaxHeadNote is read
// for a log with a hybrid pin (an answer other than 413), one above
// MaxHeadNoteHybrid is refused with 413; a log with an Ed25519 pin keeps
// MaxHeadNote. A hybrid cosignature of a head near its largest size is
// merged.
func TestHybridCosignLimit(t *testing.T) {
	h := newHybridEnv(t, 1, 1)
	post := func(e *env, n int) int {
		return e.do(http.MethodPost, witness.PathCosign, witness.ContentType, bytes.Repeat([]byte("x"), n)).Code
	}
	if code := post(h, translog.MaxHeadNote+1); code == http.StatusRequestEntityTooLarge {
		t.Fatal("hybrid log refuses a body above MaxHeadNote")
	}
	if code := post(h, translog.MaxHeadNoteHybrid); code == http.StatusRequestEntityTooLarge {
		t.Fatal("hybrid log refuses a body of MaxHeadNoteHybrid")
	}
	if code := post(h, translog.MaxHeadNoteHybrid+1); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("hybrid log, body above MaxHeadNoteHybrid: %d", code)
	}
	e := newEnv(t, 1, 1)
	if code := post(e, translog.MaxHeadNote+1); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("Ed25519 log, body above MaxHeadNote: %d", code)
	}
	if code := post(e, translog.MaxHeadNote); code == http.StatusRequestEntityTooLarge {
		t.Fatal("Ed25519 log refuses a body of MaxHeadNote")
	}

	// A real cosignature body above MaxHeadNote: the candidate with its
	// hybrid log line and the witness line plus hybrid lines of foreign
	// witnesses, which the server drops.
	h.srv.Tick()
	c := h.srv.Candidate()
	text, _ := c.Text()
	ss := []note.Signer{h.signer, hybridSigner(t, h.ws[0])}
	for i := 0; i < 4; i++ {
		w, _ := newHybridWit(t, t.TempDir(), 10+i)
		ss = append(ss, hybridSigner(t, w))
	}
	body, err := note.Sign(&note.Note{Text: string(text)}, ss...)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) <= translog.MaxHeadNote {
		t.Fatalf("body of %d bytes", len(body))
	}
	if code := h.do(http.MethodPost, witness.PathCosign, witness.ContentType, body).Code; code != http.StatusOK {
		t.Fatalf("hybrid cosignature of %d bytes: %d", len(body), code)
	}
	if hd, err := h.openHead(h.headFile(c.Size)); err != nil || len(hd.Sigs) != 2 {
		t.Fatalf("published: %v", err)
	}
}

// TestHybridEd25519PartRefused: a line of the Ed25519 part of a hybrid
// witness key under the witness's name is no cosignature: it is not
// merged and the head is not published.
func TestHybridEd25519PartRefused(t *testing.T) {
	h := newHybridEnv(t, 1, 1)
	h.srv.Tick()
	c := h.srv.Candidate()
	text, _ := c.Text()
	body, err := note.Sign(&note.Note{Text: string(text)}, h.signer, edPartSigner(t, h.ws[0]))
	if err != nil {
		t.Fatal(err)
	}
	if code := h.do(http.MethodPost, witness.PathCosign, witness.ContentType, body).Code; code == http.StatusOK {
		t.Fatal("Ed25519 line of a hybrid witness accepted")
	}
	if len(h.srv.Candidate().Sigs) != 1 || h.headFile(c.Size) != nil {
		t.Fatal("Ed25519 line of a hybrid witness merged")
	}
}
