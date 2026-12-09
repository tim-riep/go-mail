package translog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/store"
)

// Task 62 (P6): hybrid witnesses and heads (PLAN 2.7 "Hybride Zeugen und
// Köpfe", 3.7, 3.8; Entwurf 2.10, 2.14). A hybrid witness entry gives
// only a hybrid verifier, an Ed25519 cosignature of a hybrid witness
// never counts, no part of a witness key repeats, the quorum counts
// each part once, and a hybrid head may take MaxHeadNoteHybrid while
// every other head keeps MaxHeadNote.

// writeVectors rewrites the files of testdata/ instead of comparing.
var writeVectors = flag.Bool("write-hybrid-heads", false, "rewrite testdata/hybrid-head*.note")

// hybridWitnessKey returns the hybrid key of test witness label from
// fixed seeds.
func hybridWitnessKey(t testing.TB, label string) *keys.HybridPrivateKey {
	t.Helper()
	es := sha256.Sum256([]byte("task 62 witness ed25519 " + label))
	ms := sha256.Sum256([]byte("task 62 witness mldsa65 " + label))
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), ms[:])
	if err != nil {
		t.Fatal(err)
	}
	return &keys.HybridPrivateKey{Ed25519: ed25519.NewKeyFromSeed(es[:]), MLDSA: sk}
}

// newHybridWitness returns a hybrid test witness name with the key of
// label.
func newHybridWitness(t testing.TB, name, label string) twit {
	t.Helper()
	k := hybridWitnessKey(t, label)
	s, err := NewHybridWitnessSigner(name, k)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewHybridWitnessVerifier(name, k.Public())
	if err != nil {
		t.Fatal(err)
	}
	return twit{name: name, signer: s, verifier: v, pub: k.Public().Ed25519}
}

// newHybridWitnesses returns n hybrid test witnesses with fixed keys.
func newHybridWitnesses(t testing.TB, n int) []twit {
	t.Helper()
	out := make([]twit, n)
	for i := range out {
		out[i] = newHybridWitness(t, fmt.Sprintf("witness-%d", i), fmt.Sprint(i))
	}
	return out
}

// edPartSigner signs as the Ed25519 part of a hybrid witness alone: an
// Ed25519 note signer with the witness's name.
func edPartSigner(t testing.TB, name string, k *keys.HybridPrivateKey) note.Signer {
	t.Helper()
	v, err := NewWitnessVerifier(name, k.Public().Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	return &edSigner{name: name, hash: v.KeyHash(), priv: k.Ed25519}
}

// TestHybridWitnessKey: the verifier and signer of a hybrid witness
// (2.7, 3.7): key hash over name, newline, 0xff, the identifier and both
// keys; the cosignature line the key hash and a hybrid signature under
// keys.DomainNote; the Ed25519 part alone verifies nothing.
func TestHybridWitnessKey(t *testing.T) {
	k := hybridWitnessKey(t, "a")
	pub := k.Public()
	v, err := NewWitnessEntryVerifier("w", pub.Ed25519, pub.MLDSA)
	if err != nil {
		t.Fatal(err)
	}
	key := append(append(append([]byte{0xff}, NoteHybridID...), pub.Ed25519...), pub.MLDSA.Bytes()...)
	sum := sha256.Sum256(append([]byte("w\n"), key...))
	if v.KeyHash() != binary.BigEndian.Uint32(sum[:4]) || v.Name() != "w" || !bytes.Equal(HybridNoteKey(pub), key) ||
		NoteKeyHash("w", key) != v.KeyHash() {
		t.Fatal("key hash of a hybrid witness")
	}
	wk, ok := witnessKey(v)
	if !ok || !wk.IsHybrid() || !wk.MLDSA.Equal(pub.MLDSA) || !bytes.Equal(wk.Ed25519, pub.Ed25519) {
		t.Fatal("witnessKey of a hybrid witness")
	}
	s, err := NewHybridWitnessSigner("w", k)
	if err != nil || s.KeyHash() != v.KeyHash() || s.Name() != "w" {
		t.Fatal("signer of a hybrid witness")
	}
	h := &Head{Origin: testOrigin, Size: 1, Hash: [32]byte{2}, Time: t0}
	text, _ := h.Text()
	sig, err := s.Sign(text)
	if err != nil || len(sig) != keys.HybridSignatureSize || !v.Verify(text, sig) {
		t.Fatal("hybrid cosignature")
	}
	if again, _ := s.Sign(text); !bytes.Equal(again, sig) {
		t.Fatal("hybrid cosignature not deterministic")
	}
	if !keys.VerifyHybrid(pub, keys.DomainNote, text, sig) {
		t.Fatal("cosignature not under keys.DomainNote")
	}
	if v.Verify(text, ed25519.Sign(k.Ed25519, text)) || v.Verify(text, sig[:64]) || v.Verify(text, flip(sig, 100)) {
		t.Fatal("hybrid witness verifier accepted a partial signature")
	}
	if _, err := NewHybridWitnessSigner(LogSignerName, k); !errors.Is(err, ErrWitness) {
		t.Fatalf("witness signer with the log's name: %v", err)
	}
	if _, err := NewHybridWitnessVerifier(LogSignerName, pub); !errors.Is(err, ErrWitness) {
		t.Fatalf("witness verifier with the log's name: %v", err)
	}
	for _, name := range []string{"", "a b", "a+b"} {
		if _, err := NewHybridWitnessVerifier(name, pub); !errors.Is(err, ErrWitness) {
			t.Fatalf("witness verifier named %q: %v", name, err)
		}
	}
	if _, err := NewHybridWitnessVerifier("w", &keys.HybridPublicKey{Ed25519: pub.Ed25519}); !errors.Is(err, ErrWitness) {
		t.Fatalf("hybrid witness without ML-DSA key: %v", err)
	}
	if _, err := NewHybridWitnessSigner("w", &keys.HybridPrivateKey{Ed25519: k.Ed25519}); !errors.Is(err, ErrWitness) {
		t.Fatalf("hybrid witness signer without ML-DSA key: %v", err)
	}
}

// TestHybridCosignatures: a head of a hybrid log counts hybrid
// cosignatures of hybrid witnesses; an Ed25519 cosignature of a hybrid
// witness never counts, neither under the Ed25519 key hash (unknown
// key) nor under the hybrid key hash (does not verify).
func TestHybridCosignatures(t *testing.T) {
	e := newHybridEnv(t, 1)
	e.ws = newHybridWitnesses(t, 3)
	e.min = 2
	h := e.headOf(e.now.UnixMilli())
	k0, k1 := hybridWitnessKey(t, "0"), hybridWitnessKey(t, "1")

	check := func(msg []byte) error {
		v := hVerifier(e, e.p.hids(t, 1))
		v.LogKeys = []LogKey{{Gen: 1, Verifier: hLogKey(e, 1), IdentityGen: 1, ValidFrom: t0 - day, Logged: true}}
		hd := *h
		hd.Note = msg
		return v.CheckHead(&hd, nil)
	}
	if err := check(sign(t, h, e.signer, e.ws[0].signer, e.ws[1].signer)); err != nil {
		t.Fatalf("two hybrid cosignatures: %v", err)
	}
	// One hybrid cosignature and the Ed25519 one of the second witness:
	// below the quorum.
	if err := check(sign(t, h, e.signer, e.ws[0].signer, edPartSigner(t, e.ws[1].name, k1))); !errors.Is(err, ErrWitness) {
		t.Fatalf("Ed25519 cosignature of a hybrid witness counted: %v", err)
	}
	// Only Ed25519 cosignatures of hybrid witnesses.
	if err := check(sign(t, h, e.signer, edPartSigner(t, e.ws[0].name, k0), edPartSigner(t, e.ws[1].name, k1))); !errors.Is(err, ErrWitness) {
		t.Fatalf("Ed25519 cosignatures of hybrid witnesses counted: %v", err)
	}
	// An Ed25519 signature under the hybrid key hash does not verify.
	text, _ := h.Text()
	edSig := ed25519.Sign(k1.Ed25519, text)
	line := binary.BigEndian.AppendUint32(nil, e.ws[1].verifier.KeyHash())
	forged := append(bytes.Clone(sign(t, h, e.signer, e.ws[0].signer)),
		[]byte("— "+e.ws[1].name+" "+base64.StdEncoding.EncodeToString(append(line, edSig...))+"\n")...)
	if err := check(forged); !errors.Is(err, ErrHead) {
		t.Fatalf("Ed25519 signature under the hybrid key hash: %v", err)
	}
	// The operator log counts alike (PublishHead).
	l, err := Open(hServerOptions(e))
	if err != nil {
		t.Fatal(err)
	}
	op := l.(Operator)
	if !op.Hybrid() {
		t.Fatal("operator log of a hybrid pin not hybrid")
	}
	hd := *h
	hd.Note = sign(t, h, e.signer, e.ws[0].signer, edPartSigner(t, e.ws[1].name, k1))
	if err := op.PublishHead(&hd); !errors.Is(err, ErrWitness) {
		t.Fatalf("PublishHead with an Ed25519 cosignature of a hybrid witness: %v", err)
	}
	hd.Note = sign(t, h, e.signer, e.ws[0].signer, e.ws[1].signer)
	if err := op.PublishHead(&hd); err != nil {
		t.Fatalf("PublishHead with hybrid cosignatures: %v", err)
	}
	c, v := hClient(e)
	if _, err := c.Refresh(e.now); err != nil || v.Last == nil || v.Last.Size != h.Size {
		t.Fatalf("client refresh of a hybrid head: %v", err)
	}
}

// hLogKey returns the hybrid log verifier of ingest generation g.
func hLogKey(e *tenv, g uint32) note.Verifier {
	e.t.Helper()
	v, err := NewHybridLogVerifier(e.p.hingest(e.t, g).Public())
	if err != nil {
		e.t.Fatal(err)
	}
	return v
}

// TestWitnessSetForm (checkWitnessSet): every witness has the form of
// the identities (keys.ErrForm), and no part of a witness key repeats
// under another name (2.7, Entwurf 2.10). Checked through the client
// Verifier and the operator log.
func TestWitnessSetForm(t *testing.T) {
	p := newPlat(t)
	hids := p.hids(t, 1)
	eids := p.ids(t, 1)
	a, b := hybridWitnessKey(t, "a"), hybridWitnessKey(t, "b")
	hv := func(name string, ed ed25519.PublicKey, ml *mldsa.PublicKey) note.Verifier {
		v, err := NewHybridWitnessVerifier(name, &keys.HybridPublicKey{Ed25519: ed, MLDSA: ml})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	edw := newWitnesses(t, 1)[0].verifier
	ok := []note.Verifier{hv("a", a.Public().Ed25519, a.MLDSA.PublicKey()), hv("b", b.Public().Ed25519, b.MLDSA.PublicKey())}
	if err := checkWitnessSet(ok, 2, true); err != nil {
		t.Fatalf("hybrid set: %v", err)
	}
	for name, c := range map[string]struct {
		ws     []note.Verifier
		hybrid bool
		form   bool
	}{
		"shared Ed25519 part":         {[]note.Verifier{ok[0], hv("b", a.Public().Ed25519, b.MLDSA.PublicKey())}, true, false},
		"shared ML-DSA part":          {[]note.Verifier{ok[0], hv("b", b.Public().Ed25519, a.MLDSA.PublicKey())}, true, false},
		"same key, two names":         {[]note.Verifier{ok[0], hv("b", a.Public().Ed25519, a.MLDSA.PublicKey())}, true, false},
		"Ed25519 witness, hybrid pin": {[]note.Verifier{edw}, true, true},
		"mixed, hybrid pin":           {[]note.Verifier{ok[0], edw}, true, true},
		"hybrid witness, Ed25519 pin": {[]note.Verifier{ok[0]}, false, true},
		"mixed, Ed25519 pin":          {[]note.Verifier{edw, ok[0]}, false, true},
	} {
		min := len(c.ws)/2 + 1
		err := checkWitnessSet(c.ws, min, c.hybrid)
		if !errors.Is(err, ErrWitness) || errors.Is(err, keys.ErrForm) != c.form {
			t.Errorf("%s: %v", name, err)
		}
		ids := eids
		if c.hybrid {
			ids = hids
		}
		v := &Verifier{Origin: testOrigin, Witnesses: c.ws, MinWitnesses: min, Identity: ids[0], Identities: ids, Now: e0}
		if err := v.CheckHead(&Head{Origin: testOrigin, Size: 1, Time: t0}, nil); !errors.Is(err, ErrWitness) || errors.Is(err, keys.ErrForm) != c.form {
			t.Errorf("%s: client Verifier: %v", name, err)
		}
		st, err := store.Init(filepath.Join(t.TempDir(), "data"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Open(Options{Store: st, Identities: ids, Witnesses: c.ws, MinWitnesses: min}); !errors.Is(err, ErrWitness) || errors.Is(err, keys.ErrForm) != c.form {
			t.Errorf("%s: operator log: %v", name, err)
		}
	}
}

// e0 is a clock at t0.
func e0() time.Time { return time.UnixMilli(t0) }

// TestQuorumParts (quorum): a cosignature counts only when neither part
// of its witness's key counted before. checkWitnessSet refuses such a
// set; quorum does not rely on it.
func TestQuorumParts(t *testing.T) {
	a, b, c := hybridWitnessKey(t, "a"), hybridWitnessKey(t, "b"), hybridWitnessKey(t, "c")
	mk := func(name string, ed *keys.HybridPrivateKey, ml *keys.HybridPrivateKey) twit {
		k := &keys.HybridPrivateKey{Ed25519: ed.Ed25519, MLDSA: ml.MLDSA}
		s, err := NewHybridWitnessSigner(name, k)
		if err != nil {
			t.Fatal(err)
		}
		v, err := NewHybridWitnessVerifier(name, k.Public())
		if err != nil {
			t.Fatal(err)
		}
		return twit{name: name, signer: s, verifier: v}
	}
	h := &Head{Origin: testOrigin, Size: 1, Time: t0}
	count := func(ws ...twit) int {
		var vs []note.Verifier
		var ss []note.Signer
		for _, w := range ws {
			vs = append(vs, w.verifier)
			ss = append(ss, w.signer)
		}
		n, err := note.Open(sign(t, h, ss...), note.VerifierList(vs...))
		if err != nil {
			t.Fatal(err)
		}
		return quorum(n.Sigs, vs)
	}
	if n := count(mk("1", a, a), mk("2", b, b), mk("3", c, c)); n != 3 {
		t.Fatalf("three distinct witnesses count %d", n)
	}
	if n := count(mk("1", a, a), mk("2", a, b)); n != 1 {
		t.Fatalf("shared Ed25519 part counts %d", n)
	}
	if n := count(mk("1", a, a), mk("2", b, a)); n != 1 {
		t.Fatalf("shared ML-DSA part counts %d", n)
	}
	if n := count(mk("1", a, b), mk("2", b, a), mk("3", c, c)); n != 3 {
		t.Fatalf("crossed parts count %d", n)
	}
	// Ed25519 witnesses count by their key as before.
	ws := newWitnesses(t, 2)
	if n := count(ws...); n != 2 {
		t.Fatalf("Ed25519 witnesses count %d", n)
	}
}

// bigHybridHead returns a head of a hybrid log with an origin of
// MaxOrigin bytes, the hybrid log signature and MaxWitnesses hybrid
// cosignatures by witnesses with names of 64 bytes, and the witnesses.
// With size MaxTreeSize (13 digits) and the time math.MaxInt64 (19
// digits) it is the largest valid hybrid head: 77,918 bytes. Entwurf
// 2.14 bounds it by 77,928 bytes, counting a text of MaxHeadText (223)
// bytes, which a valid head never fills (10 bytes stay free).
func bigHybridHead(t testing.TB, e *tenv, size, ms int64) (*Head, []twit) {
	t.Helper()
	var ws []twit
	for i := 0; i < MaxWitnesses; i++ {
		name := fmt.Sprintf("%02d", i) + strings.Repeat("w", 62)
		ws = append(ws, newHybridWitness(t, name, fmt.Sprint("big ", i)))
	}
	h := &Head{Origin: strings.Repeat("o", MaxOrigin), Size: size, Hash: sha256.Sum256([]byte("big")), Time: ms}
	ss := []note.Signer{e.signer}
	for _, w := range ws {
		ss = append(ss, w.signer)
	}
	h.Note = sign(t, h, ss...)
	return h, ws
}

// TestHybridHeadLimit (Entwurf 2.14): a hybrid head up to
// MaxHeadNoteHybrid is read wherever the form is hybrid; MaxHeadNote
// stays the limit of OpenHead and of every head that is not hybrid.
func TestHybridHeadLimit(t *testing.T) {
	if MaxHeadNote != 16<<10 || MaxHeadNoteHybrid != 96<<10 || MaxHeadNoteFor(false) != MaxHeadNote || MaxHeadNoteFor(true) != MaxHeadNoteHybrid {
		t.Fatal("limits of heads")
	}
	e := newHybridEnv(t, 1)
	h, ws := bigHybridHead(t, e, MaxTreeSize, math.MaxInt64)
	// The largest valid hybrid head (Entwurf 2.14 bounds it by 77,928
	// bytes with a text of MaxHeadText bytes; a valid text takes at most
	// 213 of them): 77,918 bytes, far above MaxHeadNote.
	if text, err := h.Text(); err != nil || len(text) != MaxHeadText-10 {
		t.Fatalf("text of the largest head: %d bytes (%v)", len(text), err)
	}
	if n := len(h.Note); n != 77918 || n > 77928 {
		t.Fatalf("largest hybrid head takes %d bytes, want 77,918 (Entwurf 2.14 bound 77,928)", n)
	}
	var vs []note.Verifier
	for _, w := range ws {
		vs = append(vs, w.verifier)
	}
	known := note.VerifierList(append([]note.Verifier{hLogKey(e, 1)}, vs...)...)
	if got, err := OpenHeadForm(h.Note, known, true); err != nil || len(got.Sigs) != 1+MaxWitnesses {
		t.Fatalf("hybrid head of %d bytes: %v", len(h.Note), err)
	}
	if _, err := OpenHead(h.Note, known); !errors.Is(err, ErrHead) || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("OpenHead keeps MaxHeadNote: %v", err)
	}
	if _, err := OpenHeadForm(h.Note, known, false); !errors.Is(err, ErrHead) || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("OpenHeadForm of the Ed25519 form: %v", err)
	}
	long := append(bytes.Clone(h.Note), bytes.Repeat([]byte{'x'}, MaxHeadNoteHybrid+1-len(h.Note))...)
	if _, err := OpenHeadForm(long, known, true); !errors.Is(err, ErrHead) || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("hybrid head above MaxHeadNoteHybrid: %v", err)
	}
	if _, err := OpenHeadForm(long[:MaxHeadNoteHybrid], known, true); err == nil || strings.Contains(err.Error(), "too long") {
		t.Fatalf("note of MaxHeadNoteHybrid bytes refused for its size: %v", err)
	}
	// The client Verifier takes the limit from the pinned identities
	// (a head of the same lines at a time it accepts).
	h, _ = bigHybridHead(t, e, 3, t0)
	v := &Verifier{Origin: h.Origin, Witnesses: vs, MinWitnesses: MaxWitnesses/2 + 1, Identity: e.p.hids(t, 1)[0], Identities: e.p.hids(t, 1),
		LogKeys: []LogKey{{Gen: 1, Verifier: hLogKey(e, 1), IdentityGen: 1, ValidFrom: t0 - day, Logged: true}}, Now: e0}
	if err := v.CheckHead(h, nil); err != nil {
		t.Fatalf("client Verifier, hybrid head of %d bytes: %v", len(h.Note), err)
	}
	// A head that is not hybrid above MaxHeadNote: refused for its size
	// by the Verifier of an Ed25519 pin, before any signature counts.
	ee := newEnv(t, 1, 1)
	eh := ee.headOf(t0)
	eh.Note = append(sign(t, eh, ee.all()...), bytes.Repeat([]byte{'x'}, MaxHeadNote)...)
	ev := ee.verifier()
	if err := ev.CheckHead(eh, nil); !errors.Is(err, ErrHead) || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("Ed25519 head above MaxHeadNote: %v", err)
	}
}

// TestHybridHeadLimitLog: the log takes the limit of heads/<n>.sig from
// the identities it is opened with: a published hybrid head with the
// lines of the largest head (some 77,900 bytes at this size and time) is
// written (PublishHead), read (Head, Refresh) and kept by RepairTree;
// the same file under an Ed25519 pin is too large.
func TestHybridHeadLimitLog(t *testing.T) {
	e := newHybridEnv(t, 1)
	tr := e.tree()
	h, ws := bigHybridHead(t, e, tr.Size, t0)
	h.Hash = tr.Hash
	e.ws = ws
	e.min = MaxWitnesses/2 + 1
	ss := []note.Signer{e.signer}
	for _, w := range ws {
		ss = append(ss, w.signer)
	}
	opts := hServerOptions(e)
	opts.Origin = h.Origin
	l, err := Open(opts)
	if err != nil {
		t.Fatal(err)
	}
	op := l.(Operator)
	h.Note = sign(t, h, ss...)
	if len(h.Note) <= MaxHeadNote {
		t.Fatalf("head of %d bytes", len(h.Note))
	}
	if err := op.PublishHead(h); err != nil {
		t.Fatalf("PublishHead of a hybrid head of %d bytes: %v", len(h.Note), err)
	}
	got, err := op.Head()
	if err != nil || len(got.Sigs) != 1+MaxWitnesses {
		t.Fatalf("Head of a hybrid head of %d bytes: %v", len(h.Note), err)
	}
	if _, err := op.SignHead(e.signer, e.now.Add(time.Hour)); err != nil {
		t.Fatalf("SignHead on a hybrid head of %d bytes: %v", len(h.Note), err)
	}
	if err := RepairTree(opts); err != nil {
		t.Fatalf("RepairTree with a hybrid head of %d bytes: %v", len(h.Note), err)
	}
	v := &Verifier{Origin: h.Origin, MinWitnesses: e.min, Identity: e.p.hids(t, 1)[0], Identities: e.p.hids(t, 1), Now: func() time.Time { return e.now }}
	for _, w := range ws {
		v.Witnesses = append(v.Witnesses, w.verifier)
	}
	c, err := Open(Options{Store: e.st, Verifier: v, IndexFile: filepath.Join(t.TempDir(), "index.json")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Refresh(e.now); err != nil || v.Last == nil || len(v.Last.Note) != len(h.Note) {
		t.Fatalf("client refresh of a hybrid head of %d bytes: %v", len(h.Note), err)
	}
	// The same data directory under an Ed25519 operator: the head file
	// is too long for the form (and has no valid log line for it).
	l2, err := Open(Options{Store: e.st, Identities: e.p.ids(t, 1)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l2.(Operator).Head(); !errors.Is(err, ErrHead) || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("hybrid head of %d bytes under an Ed25519 pin: %v", len(h.Note), err)
	}
	data, err := os.ReadFile(e.path(HeadPath(h.Size)))
	if err != nil || !bytes.Equal(data, h.Note) {
		t.Fatal("stored hybrid head")
	}
	ll := &fileLog{f: &files{root: e.st.Root}, ids: e.p.ids(t, 1)}
	if _, _, err := splitNoteMax(data, ll.maxHeadNote()); !errors.Is(err, ErrHead) {
		t.Fatalf("splitNote of a hybrid head under an Ed25519 log: %v", err)
	}
	if _, err := ll.f.moveHeadAsideMax(h.Size, sha256.Sum256(data), ll.maxHeadNote()); !errors.Is(err, ErrConsistency) || !errors.Is(err, store.ErrTooLarge) && !strings.Contains(err.Error(), "too large") {
		t.Fatalf("moveHeadAside of a hybrid head under an Ed25519 log: %v", err)
	}
}

// TestHybridHeadVectors: the hybrid heads of testdata/ (Restpunkt P6
// from task 60, Entwurf 4 P6): hybrid-head.note is the head of
// TestHybridHeadVector (hybrid log signature only), hybrid-head-
// cosigned.note the same text with the cosignatures of three hybrid
// witnesses with fixed keys. Signatures are deterministic, so both are
// compared byte for byte.
func TestHybridHeadVectors(t *testing.T) {
	seed := keys.Seed{0x60, 0x3b}
	root := keys.DerivePlatform(&seed)
	defer root.Zero()
	k, err := root.HybridIngestKey(1)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewHybridLogSigner(k)
	if err != nil {
		t.Fatal(err)
	}
	lv, err := NewHybridLogVerifier(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	h := &Head{Origin: testOrigin, Size: 3, Hash: sha256.Sum256([]byte("task 60")), Time: t0}
	plain := sign(t, h, s)
	if sum := sha256.Sum256(plain); fmt.Sprintf("%x", sum) != "ba21a6597347e5a0c97d13f5773c795f90db2938d57f3e8641f208fd54ef303b" {
		t.Fatal("head of TestHybridHeadVector changed")
	}
	ws := newHybridWitnesses(t, 3)
	ss := []note.Signer{s}
	vs := []note.Verifier{lv}
	for _, w := range ws {
		ss = append(ss, w.signer)
		vs = append(vs, w.verifier)
	}
	cosigned := sign(t, h, ss...)
	for name, want := range map[string][]byte{"hybrid-head.note": plain, "hybrid-head-cosigned.note": cosigned} {
		p := filepath.Join("testdata", name)
		if *writeVectors {
			if err := os.WriteFile(p, want, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s differs from the head signed now", name)
		}
		n, err := note.Open(got, note.VerifierList(vs...))
		if err != nil || n.Text != string(mustText(t, h)) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	got, err := OpenHeadForm(cosigned, note.VerifierList(vs...), true)
	if err != nil || len(got.Sigs) != 4 {
		t.Fatalf("cosigned vector: %v", err)
	}
	if q := quorum(got.Sigs, vs[1:]); q != 3 {
		t.Fatalf("cosigned vector counts %d witnesses", q)
	}
}

func mustText(t testing.TB, h *Head) []byte {
	t.Helper()
	b, err := h.Text()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// longSigner signs with a signature line of n bytes under a key that no
// verifier knows: note.Open drops the line, so the note stays valid, but
// it is long.
type longSigner struct{ n int }

func (s longSigner) Name() string                { return "unknown.example/long" }
func (s longSigner) KeyHash() uint32             { return 0x62626262 }
func (s longSigner) Sign([]byte) ([]byte, error) { return bytes.Repeat([]byte{0x62}, s.n), nil }

// TestEd25519HeadTooLong (review 62-2 N2): under an Ed25519 pin a validly
// signed head above MaxHeadNote (a long line of an unknown key) in
// heads/<n>.sig is too long wherever it is read: Head (headLines), a
// client Refresh (openHead), SignHead (headReader.read of the published
// head; Append does not read heads/) and PublishHead (the note itself).
// The limit comes from the pin, never from the size of the file.
func TestEd25519HeadTooLong(t *testing.T) {
	e := newEnv(t, 1, 1)
	h := e.headOf(e.now.UnixMilli())
	h.Note = sign(t, h, append(e.all(), longSigner{20 << 10})...)
	if len(h.Note) <= MaxHeadNote || len(h.Note) > MaxHeadNoteHybrid {
		t.Fatalf("note of %d bytes", len(h.Note))
	}
	if _, err := OpenHeadForm(h.Note, e.known(), true); err != nil {
		t.Fatalf("the long note is valid in itself: %v", err)
	}
	tooLong := func(what string, err error) {
		t.Helper()
		if err == nil || !(strings.Contains(err.Error(), "too long") || strings.Contains(err.Error(), "too large")) {
			t.Errorf("%s of a head of %d bytes under an Ed25519 pin: %v", what, len(h.Note), err)
		}
	}
	op, err := Open(e.serverOptions())
	if err != nil {
		t.Fatal(err)
	}
	// PublishHead refuses the note itself.
	err = op.(Operator).PublishHead(h)
	tooLong("PublishHead", err)
	if !errors.Is(err, ErrHead) {
		t.Errorf("PublishHead: %v", err)
	}
	// The same note written to heads/<n>.sig by someone with write access.
	if err := store.WriteFileAtomic(e.path(HeadPath(h.Size)), h.Note); err != nil {
		t.Fatal(err)
	}
	_, err = op.Head()
	tooLong("Head", err)
	if !errors.Is(err, ErrHead) {
		t.Errorf("Head: %v", err)
	}
	c, _ := e.client()
	_, err = c.Refresh(e.now)
	tooLong("client Refresh", err)
	// Head of the client log reads the file with the limit of its pin
	// (fileLog.openHead), before any Verifier check.
	_, err = c.Head()
	tooLong("client Head", err)
	if !errors.Is(err, ErrHead) || !strings.Contains(err.Error(), "too large") {
		t.Errorf("client Head: %v", err)
	}
	_, err = op.(Operator).SignHead(e.signer, e.now.Add(time.Hour))
	tooLong("SignHead", err)
	// Append does not read heads/: it works on.
	if _, err := op.Append(KindAddress, e.addr(t, "a@example.org", newMbx(t), t0, 1)); err != nil {
		t.Fatalf("Append: %v", err)
	}
}

// TestQuorumAfterOpen (review 62-1 H2): Open keeps its own copy of
// Options.Witnesses. A caller that puts a witness with a shared Ed25519
// part into the slice it passed after Open changes nothing: the second
// line is no witness of the log, the quorum of 2 is not reached. And
// PublishHead counts each part once even with such a working copy.
func TestQuorumAfterOpen(t *testing.T) {
	e := newHybridEnv(t, 1)
	e.ws = newHybridWitnesses(t, 2)
	e.min = 2
	opts := hServerOptions(e)
	wv := opts.Witnesses
	l, err := Open(opts)
	if err != nil {
		t.Fatal(err)
	}
	a := hybridWitnessKey(t, "0")
	c := hybridWitnessKey(t, "c")
	shared := &keys.HybridPrivateKey{Ed25519: a.Ed25519, MLDSA: c.MLDSA}
	cs, err := NewHybridWitnessSigner("witness-c", shared)
	if err != nil {
		t.Fatal(err)
	}
	cv, err := NewHybridWitnessVerifier("witness-c", shared.Public())
	if err != nil {
		t.Fatal(err)
	}
	wv[1] = cv // changed after Open
	h := e.headOf(e.now.UnixMilli())
	hd := *h
	hd.Note = sign(t, h, e.signer, e.ws[0].signer, cs)
	if err := l.(Operator).PublishHead(&hd); !errors.Is(err, ErrWitness) {
		t.Fatalf("witness put into Options.Witnesses after Open: %v", err)
	}
	// The quorum of PublishHead counts each part once even in a working
	// copy that Open did not check (white box, defence in depth: Open
	// refuses such a set, so only a change inside the package gets
	// there).
	wb, err := Open(hServerOptions(e))
	if err != nil {
		t.Fatal(err)
	}
	wb.(*operatorLog).opts.Witnesses[1] = cv
	if err := wb.(Operator).PublishHead(&hd); !errors.Is(err, ErrWitness) {
		t.Fatalf("shared Ed25519 part counted twice by PublishHead: %v", err)
	}
	// The copy still holds the witnesses checked at Open.
	hd.Note = sign(t, h, e.signer, e.ws[0].signer, e.ws[1].signer)
	if err := l.(Operator).PublishHead(&hd); err != nil {
		t.Fatalf("witnesses of Open: %v", err)
	}
}

// TestPinAfterOpen (task 69): Open keeps its own copy of
// Options.Identities and Options.Revoked, down to the keys, as it does
// with the witnesses (TestQuorumAfterOpen). A caller that changes the
// slices it passed, or the keys in them, after Open changes nothing in
// the form and the bound of the log.
func TestPinAfterOpen(t *testing.T) {
	e := newHybridEnv(t, 2)
	opts := hServerOptions(e)
	opts.Revoked = []Revoked{{Role: roleIngest, Gen: 1, AtSize: 1, AtTime: e.now.UnixMilli()}}
	type idOf struct {
		gen       uint32
		pub, mlds string
	}
	snap := func(ids []Identity) []idOf {
		var out []idOf
		for _, id := range ids {
			out = append(out, idOf{id.Gen, string(id.Pub), string(id.PubMLDSA.Bytes())})
		}
		return out
	}
	wantIDs := snap(opts.Identities)
	wantRev := append([]Revoked(nil), opts.Revoked...)
	l, err := Open(opts)
	if err != nil {
		t.Fatal(err)
	}
	op := l.(*operatorLog)
	anchor := anchorHash(op.ids, op.rev)
	// Changed after Open: a generation, a byte of an Ed25519 key, the
	// ML-DSA key behind a pointer (both keys at the first and at the
	// last identity) and an element of the revocation list.
	opts.Identities[0].Gen = 7
	opts.Identities[0].Pub[0] ^= 1
	*opts.Identities[0].PubMLDSA = *hybridWitnessKey(t, "d").Public().MLDSA
	opts.Identities[1].Pub[0] ^= 1
	*opts.Identities[1].PubMLDSA = *hybridWitnessKey(t, "c").Public().MLDSA
	opts.Revoked[0].AtSize = 2
	if got := snap(op.ids); fmt.Sprint(got) != fmt.Sprint(wantIDs) {
		t.Fatalf("identities of the log changed with the caller's slice")
	}
	if fmt.Sprint(op.rev) != fmt.Sprint(wantRev) {
		t.Fatalf("revocation list of the log changed with the caller's slice: %v", op.rev)
	}
	if anchorHash(op.ids, op.rev) != anchor || !op.hybrid() {
		t.Fatal("form or bound of the log changed after Open")
	}
}

// TestHybridHeadLimitMerge (review 62-1 N1, 62-2 N3): PublishHead merges
// the lines of the stored hybrid head above MaxHeadNote of the same text
// (operator.go, prev of the same size), and RepairTree moves a revoked
// hybrid head above MaxHeadNote aside with the limit of the form.
func TestHybridHeadLimitMerge(t *testing.T) {
	e := newHybridEnv(t, 1)
	tr := e.tree()
	h, ws := bigHybridHead(t, e, tr.Size, e.now.UnixMilli())
	h.Hash = tr.Hash
	e.ws = ws
	e.min = MaxWitnesses/2 + 1
	opts := hServerOptions(e)
	opts.Origin = h.Origin
	l, err := Open(opts)
	if err != nil {
		t.Fatal(err)
	}
	op := l.(Operator)
	// First the log and nine witnesses (the quorum), then the log and
	// the other seven, below the quorum alone: the stored note (above
	// MaxHeadNote) is merged, not dropped.
	first := []note.Signer{e.signer}
	for _, w := range ws[:9] {
		first = append(first, w.signer)
	}
	h.Note = sign(t, h, first...)
	if len(h.Note) <= MaxHeadNote {
		t.Fatalf("first head of %d bytes", len(h.Note))
	}
	if err := op.PublishHead(h); err != nil {
		t.Fatal(err)
	}
	second := []note.Signer{e.signer}
	for _, w := range ws[9:] {
		second = append(second, w.signer)
	}
	h2 := *h
	h2.Note = sign(t, h, second...)
	if err := op.PublishHead(&h2); err != nil {
		t.Fatal(err)
	}
	got, err := op.Head()
	if err != nil || len(got.Sigs) != 1+MaxWitnesses {
		n := 0
		if got != nil {
			n = len(got.Sigs)
		}
		t.Fatalf("merged head keeps %d lines: %v", n, err)
	}
	// A revoked hybrid head above MaxHeadNote: signed at T by ingest
	// generation 1, which the pin revokes from T on (Options.Revoked),
	// and written to heads/ past PublishHead. RepairTree reads it with
	// the limit of the form and moves it aside.
	T := e.now.Add(time.Hour).UnixMilli()
	tr = e.tree()
	rh := &Head{Origin: h.Origin, Size: tr.Size, Hash: tr.Hash, Time: T}
	all := []note.Signer{e.signer}
	for _, w := range ws {
		all = append(all, w.signer)
	}
	rh.Note = sign(t, rh, all...)
	if err := store.WriteFileAtomic(e.path(HeadPath(rh.Size)), rh.Note); err != nil {
		t.Fatal(err)
	}
	opts.Revoked = []Revoked{{Role: roleIngest, Gen: 1, AtSize: tr.Size, AtTime: T}}
	res, err := RepairTreeResult(opts)
	if err != nil || len(res.RevokedHeads) != 1 || res.RevokedHeads[0].From != HeadPath(rh.Size) {
		t.Fatalf("RepairTree with a revoked hybrid head of %d bytes: %+v %v", len(rh.Note), res, err)
	}
	moved, err := os.ReadFile(e.path(res.RevokedHeads[0].To))
	if err != nil || !bytes.Equal(moved, rh.Note) || len(moved) <= MaxHeadNote {
		t.Fatalf("moved head: %v", err)
	}
}
