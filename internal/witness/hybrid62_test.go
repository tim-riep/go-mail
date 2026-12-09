package witness

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/note"

	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/store"
	"github.com/tim-riep/go-mail/internal/translog"
)

// Task 62 (P6): hybrid witness keys (KeygenHybrid, the private and the
// public line with 0xff and the identifier, canonical base64, the hash
// over the public key), one form for all --log-key equal to the form of
// the own key, hybrid cosignatures, and the limit of heads by the form
// of the own key.

// seedReader returns 64 bytes of fixed seeds for KeygenHybrid.
func seedReader(label string) *bytes.Reader {
	a := sha256.Sum256([]byte("task 62 ed25519 " + label))
	b := sha256.Sum256([]byte("task 62 mldsa65 " + label))
	return bytes.NewReader(append(a[:], b[:]...))
}

// hybridLogKey returns a hybrid log key from fixed seeds, its signer and
// its public line.
func hybridLogKey(t testing.TB, label string) (*keys.HybridPrivateKey, note.Signer, string) {
	t.Helper()
	a := sha256.Sum256([]byte("task 62 log ed25519 " + label))
	b := sha256.Sum256([]byte("task 62 log mldsa65 " + label))
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), b[:])
	if err != nil {
		t.Fatal(err)
	}
	k := &keys.HybridPrivateKey{Ed25519: ed25519.NewKeyFromSeed(a[:]), MLDSA: ml}
	s, err := translog.NewHybridLogSigner(k)
	if err != nil {
		t.Fatal(err)
	}
	line, err := HybridVerifierKey(translog.LogSignerName, k.Public())
	if err != nil {
		t.Fatal(err)
	}
	return k, s, line
}

// recode returns line with its key data replaced by data (canonical
// base64) and, with rehash, the hash computed for name over data.
func recode(line string, data []byte, rehash bool) string {
	p := strings.SplitN(line, "+", 3)
	if rehash {
		p[1] = fmt.Sprintf("%08x", translog.NoteKeyHash(p[0], data))
	}
	return p[0] + "+" + p[1] + "+" + base64.StdEncoding.EncodeToString(data)
}

func keyData(t testing.TB, line string) []byte {
	t.Helper()
	p := strings.SplitN(line, "+", 3)
	b, err := base64.StdEncoding.DecodeString(p[2])
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestKeygenHybrid(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "w.key")
	vkey, err := KeygenHybrid("witness.example/h", p, seedReader("a"))
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	data := readFile(t, p)
	line := strings.TrimSuffix(string(data), "\n")
	if !strings.HasPrefix(line, "PRIVATE+KEY+witness.example/h+") || bytes.Count(data, []byte("\n")) != 1 || len(line) > 214 {
		t.Fatalf("key file %q", data)
	}
	priv := keyData(t, strings.TrimPrefix(line, "PRIVATE+KEY+"))
	sa := sha256.Sum256([]byte("task 62 ed25519 a"))
	sb := sha256.Sum256([]byte("task 62 mldsa65 a"))
	want := append(append(append([]byte{0xff}, translog.NoteHybridID...), sa[:]...), sb[:]...)
	if len(priv) != 95 || !bytes.Equal(priv, want) {
		t.Fatal("private key data: 0xff, identifier, Ed25519 seed, ML-DSA seed")
	}
	name, pub, err := ParseHybridVerifierKey(vkey)
	if err != nil || name != "witness.example/h" {
		t.Fatalf("public line: %v", err)
	}
	pd := keyData(t, vkey)
	if len(pd) != 2015 || pd[0] != 0xff || string(pd[1:31]) != translog.NoteHybridID || !bytes.Equal(pd, translog.HybridNoteKey(pub)) {
		t.Fatal("public key data")
	}
	// The hash of both lines is the key hash over the public key.
	h := fmt.Sprintf("%08x", translog.NoteKeyHash(name, pd))
	if strings.Split(vkey, "+")[1] != h || strings.Split(line, "+")[3] != h {
		t.Fatal("hash of the lines is not over the public key")
	}
	signer, own, hybrid, err := loadKeyForm(p)
	if err != nil || !hybrid {
		t.Fatalf("loadKeyForm: %v", err)
	}
	v, err := translog.NewHybridWitnessVerifier(name, pub)
	if err != nil || own.KeyHash() != v.KeyHash() || signer.KeyHash() != v.KeyHash() || own.Name() != name {
		t.Fatal("loaded key differs from the printed line")
	}
	msg, err := note.Sign(&note.Note{Text: "x\n"}, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := note.Open(msg, note.VerifierList(v)); err != nil {
		t.Fatal(err)
	}
	// Line lengths of Entwurf 2.10: 2,699 to 2,762 characters for names of
	// 1 to 64 bytes.
	for _, n := range []string{"a", strings.Repeat("n", MaxName)} {
		l, err := HybridVerifierKey(n, pub)
		if err != nil || len(l) != len(n)+2+8+2688 {
			t.Fatalf("line of a name of %d bytes: %d (%v)", len(n), len(l), err)
		}
	}
	// Deterministic with a given reader, never replaced, names as Keygen.
	again, err := KeygenHybrid("witness.example/h", filepath.Join(dir, "w2.key"), seedReader("a"))
	if err != nil || again != vkey {
		t.Fatal("reader not used")
	}
	if _, err := KeygenHybrid("other", p, nil); !errors.Is(err, ErrKey) || !errors.Is(err, store.ErrExists) {
		t.Fatalf("replaced: %v", err)
	}
	for _, n := range []string{"", "a b", "a+b", translog.LogSignerName, strings.Repeat("n", MaxName+1)} {
		if _, err := KeygenHybrid(n, filepath.Join(dir, "n.key"), nil); !errors.Is(err, ErrKey) {
			t.Fatalf("name %q: %v", n, err)
		}
	}
	if _, err := KeygenHybrid("a", filepath.Join(dir, "short.key"), bytes.NewReader(make([]byte, 63))); !errors.Is(err, ErrKey) {
		t.Fatal("short randomness")
	}
	// Keygen stays Ed25519 (algorithm byte 1).
	ev, err := Keygen("e", filepath.Join(dir, "e.key"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if d := keyData(t, ev); len(d) != 33 || d[0] != 1 {
		t.Fatal("Keygen is not Ed25519")
	}
	if _, _, hybrid, err := loadKeyForm(filepath.Join(dir, "e.key")); err != nil || hybrid {
		t.Fatalf("Ed25519 key file: %v", err)
	}
}

// TestHybridKeyLines: public and private lines with non-canonical
// base64, a wrong hash, a wrong identifier, a wrong algorithm byte or a
// wrong length are refused (ErrKey; the algorithm byte with
// keys.ErrForm).
func TestHybridKeyLines(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "w.key")
	vkey, err := KeygenHybrid("w", kf, seedReader("b"))
	if err != nil {
		t.Fatal(err)
	}
	pd := keyData(t, vkey)
	// 2,015 bytes end with one "="; the two bits before it are unused.
	b64 := strings.SplitN(vkey, "+", 3)[2]
	if !strings.HasSuffix(b64, "=") || strings.HasSuffix(b64, "==") {
		t.Fatal("padding of the public line")
	}
	last := strings.IndexByte(base64Alphabet, b64[len(b64)-2])
	nonCanon := vkey[:len(vkey)-2] + string(base64Alphabet[last|1]) + "="
	if last&1 != 0 {
		nonCanon = vkey[:len(vkey)-2] + string(base64Alphabet[last&^1]) + "="
	}
	if dec := keyData(t, nonCanon); !bytes.Equal(dec, pd) {
		t.Fatal("test line does not decode to the same key")
	}
	otherID := bytes.Clone(pd)
	otherID[5] ^= 1
	lastID := bytes.Clone(pd)
	lastID[len(translog.NoteHybridID)] ^= 1 // the last byte of the identifier
	parts := strings.SplitN(vkey, "+", 3)
	rehashed := func(name string) string {
		return fmt.Sprintf("%s+%08x+%s", name, translog.NoteKeyHash(name, pd), parts[2])
	}
	edLine, err := note.NewEd25519VerifierKey("w", pd[31:63])
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		line string
		form bool
	}{
		"non-canonical base64":   {nonCanon, false},
		"no padding":             {strings.TrimSuffix(vkey, "="), false},
		"wrong hash":             {parts[0] + "+00000000+" + parts[2], false},
		"upper-case hash":        {parts[0] + "+" + strings.ToUpper(parts[1]) + "+" + parts[2], false},
		"short hash":             {parts[0] + "+" + parts[1][:7] + "+" + parts[2], false},
		"other identifier":       {recode(vkey, otherID, true), false},
		"other identifier, hash": {recode(vkey, otherID, false), false},
		"one byte more":          {recode(vkey, append(bytes.Clone(pd), 0), true), false},
		"one byte less":          {recode(vkey, pd[:len(pd)-1], true), false},
		"algorithm byte 1":       {edLine, true},
		"hybrid alg, Ed25519":    {recode(vkey, append([]byte{0xff}, pd[31:63]...), true), false},
		"name with space":        {"a b+" + parts[1] + "+" + parts[2], false},
		"name with space, hash":  {rehashed("a b"), false},
		"name too long, hash":    {rehashed(strings.Repeat("n", MaxName+1)), false},
		"newline in base64":      {parts[0] + "+" + parts[1] + "+" + parts[2][:100] + "\n" + parts[2][100:], false},
		"last identifier byte":   {recode(vkey, lastID, true), false},
		"empty":                  {"", false},
	} {
		if strings.ToUpper(parts[1]) == parts[1] && name == "upper-case hash" {
			continue // no letters in this hash
		}
		_, _, err := ParseHybridVerifierKey(c.line)
		if !errors.Is(err, ErrKey) || errors.Is(err, keys.ErrForm) != c.form {
			t.Errorf("public line, %s: %v", name, err)
		}
	}
	if _, _, err := ParseHybridVerifierKey(vkey); err != nil {
		t.Fatal(err)
	}

	// Private lines.
	line := strings.TrimSuffix(string(readFile(t, kf)), "\n")
	pp := strings.SplitN(line, "+", 5)
	sd := keyData(t, strings.Join(pp[2:], "+"))
	priv := func(hash string, data []byte) string {
		return "PRIVATE+KEY+w+" + hash + "+" + base64.StdEncoding.EncodeToString(data)
	}
	seedHash := fmt.Sprintf("%08x", translog.NoteKeyHash("w", sd))
	otherSeedID := bytes.Clone(sd)
	otherSeedID[1] ^= 1
	lastSeedID := bytes.Clone(sd)
	lastSeedID[len(translog.NoteHybridID)] ^= 1
	_, hpub, err := ParseHybridVerifierKey(vkey)
	if err != nil {
		t.Fatal(err)
	}
	pubHash := func(name string) string {
		return fmt.Sprintf("%08x", translog.NoteKeyHash(name, translog.HybridNoteKey(hpub)))
	}
	privB64 := pp[4]
	lastP := strings.IndexByte(base64Alphabet, privB64[len(privB64)-2])
	nonCanonPriv := line[:len(line)-2] + string(base64Alphabet[lastP^1]) + "="
	for name, content := range map[string]string{
		"hash over the seeds":   priv(seedHash, sd),
		"wrong hash":            priv("00000000", sd),
		"other identifier":      priv(pp[3], otherSeedID),
		"one byte more":         priv(pp[3], append(bytes.Clone(sd), 0)),
		"one byte less":         priv(pp[3], sd[:len(sd)-1]),
		"non-canonical base64":  nonCanonPriv,
		"log name":              "PRIVATE+KEY+" + translog.LogSignerName + "+" + pp[3] + "+" + pp[4],
		"upper-case hash":       "PRIVATE+KEY+w+" + strings.ToUpper(pp[3]) + "+" + pp[4],
		"name with space, hash": "PRIVATE+KEY+a b+" + pubHash("a b") + "+" + pp[4],
		"newline in base64":     "PRIVATE+KEY+w+" + pp[3] + "+" + pp[4][:50] + "\n" + pp[4][50:],
		"last identifier byte":  priv(pp[3], lastSeedID),
	} {
		if name == "upper-case hash" && strings.ToUpper(pp[3]) == pp[3] {
			continue
		}
		if name == "non-canonical base64" && !bytes.Equal(keyData(t, strings.Join(strings.SplitN(content, "+", 5)[2:], "+")), sd) {
			t.Fatal("test line does not decode to the same seeds")
		}
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "_"))
		if err := os.WriteFile(p, []byte(content+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := loadKeyForm(p); !errors.Is(err, ErrKey) {
			t.Errorf("private line, %s: %v", name, err)
		}
	}
}

const base64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

// TestLogKeyForm: all --log-key in one form, the form of the witness's
// own key (Entwurf 2.10 "Eine Form je Log"); a hybrid --log-key is read
// as a hybrid line and verifies only in hybrid form.
func TestLogKeyForm(t *testing.T) {
	_, _, hline := hybridLogKey(t, "1")
	_, _, hline2 := hybridLogKey(t, "2")
	edLog := newTestLog(t, "e")
	if _, _, err := logVerifiers([]string{hline, edLog.vkey}); !errors.Is(err, ErrKey) || !errors.Is(err, keys.ErrForm) {
		t.Fatalf("hybrid and Ed25519 log keys: %v", err)
	}
	if _, _, err := logVerifiers([]string{edLog.vkey, hline}); !errors.Is(err, ErrKey) || !errors.Is(err, keys.ErrForm) {
		t.Fatalf("Ed25519 and hybrid log keys: %v", err)
	}
	vs, hybrid, err := logVerifiers([]string{hline, hline2})
	if err != nil || !hybrid {
		t.Fatalf("two hybrid log keys: %v", err)
	}
	if _, _, err := logVerifiers([]string{hline, hline}); !errors.Is(err, ErrKey) {
		t.Fatalf("hybrid log key given twice: %v", err)
	}
	if _, hybrid, err := logVerifiers([]string{edLog.vkey}); err != nil || hybrid {
		t.Fatalf("Ed25519 log key: %v", err)
	}
	// A hybrid line with a witness name is no log key.
	wl, err := KeygenHybrid("w", filepath.Join(t.TempDir(), "w.key"), seedReader("c"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := logVerifiers([]string{wl}); !errors.Is(err, ErrKey) {
		t.Fatalf("hybrid line of a witness as log key: %v", err)
	}
	// The hybrid log verifier is that of translog.
	k, _, _ := hybridLogKey(t, "1")
	ref, err := translog.NewHybridLogVerifier(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	if v, err := vs.Verifier(translog.LogSignerName, ref.KeyHash()); err != nil || v.KeyHash() != ref.KeyHash() {
		t.Fatalf("hybrid log verifier: %v", err)
	}

	// New: the form of every --log-key equals the form of the own key.
	f := newFixture(t) // Ed25519 witness
	cfg := f.config()
	f.w.Close()
	cfg.LogKeys = []string{hline}
	if _, err := New(cfg); !errors.Is(err, ErrKey) || !errors.Is(err, keys.ErrForm) {
		t.Fatalf("Ed25519 witness with a hybrid log key: %v", err)
	}
	cfg.LogKeys = []string{f.log.vkey, hline}
	if _, err := New(cfg); !errors.Is(err, ErrKey) || !errors.Is(err, keys.ErrForm) {
		t.Fatalf("log keys in two forms: %v", err)
	}
	hk := filepath.Join(f.dir, "hybrid.key")
	if _, err := KeygenHybrid("witness.test", hk, seedReader("d")); err != nil {
		t.Fatal(err)
	}
	cfg.KeyFile = hk
	cfg.LogKeys = []string{f.log.vkey}
	if _, err := New(cfg); !errors.Is(err, ErrKey) || !errors.Is(err, keys.ErrForm) {
		t.Fatalf("hybrid witness with an Ed25519 log key: %v", err)
	}
	cfg.LogKeys = []string{hline, hline2}
	w, err := New(cfg)
	if err != nil {
		t.Fatalf("hybrid witness with hybrid log keys: %v", err)
	}
	w.Close()
}

// hybridFixture is newFixture with a hybrid log key and a hybrid witness
// key.
func hybridFixture(t testing.TB) *fixture {
	t.Helper()
	f := newFixture(t)
	f.w.Close()
	_, s, line := hybridLogKey(t, "fixture")
	f.log.signer, f.log.vkey = s, line
	f.key = filepath.Join(f.dir, "hybrid.key")
	vkey, err := KeygenHybrid("witness.test", f.key, seedReader("fixture"))
	if err != nil {
		t.Fatal(err)
	}
	f.vkey = vkey
	f.state = filepath.Join(f.dir, "hstate")
	f.w = f.open()
	return f
}

// TestHybridCosign: a hybrid witness cosigns a hybrid head with a hybrid
// cosignature, keeps it across a restart, refuses a head signed by the
// Ed25519 part of the log key, and reads heads up to MaxHeadNoteHybrid;
// an Ed25519 witness keeps MaxHeadNote.
func TestHybridCosign(t *testing.T) {
	f := hybridFixture(t)
	f.log.add(t, 3)
	head := f.log.head(t, 3, f.clk.ms())
	out, err := f.w.Cosign(head, nil)
	if err != nil {
		t.Fatal(err)
	}
	name, pub, err := ParseHybridVerifierKey(f.vkey)
	if err != nil {
		t.Fatal(err)
	}
	wv, err := translog.NewHybridWitnessVerifier(name, pub)
	if err != nil {
		t.Fatal(err)
	}
	k, _, _ := hybridLogKey(t, "fixture")
	lv, err := translog.NewHybridLogVerifier(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	n, err := note.Open(out, note.VerifierList(lv, wv))
	if err != nil || len(n.Sigs) != 2 || n.Sigs[1].Name != name {
		t.Fatalf("hybrid cosignature: %v", err)
	}
	raw, _ := base64.StdEncoding.DecodeString(n.Sigs[1].Base64)
	if len(raw) != 4+keys.HybridSignatureSize || binary.BigEndian.Uint32(raw) != wv.KeyHash() {
		t.Fatal("cosignature line: key hash and hybrid signature")
	}
	// Deterministic: the same head gives the same body.
	if again, err := f.w.Cosign(head, nil); err != nil || !bytes.Equal(again, out) {
		t.Fatalf("cosignature of the same head: %v", err)
	}
	f.restart()
	if st := f.st(); st.Head == nil || st.Head.Size != 3 {
		t.Fatal("stored hybrid head not read back")
	}
	// The Ed25519 part of the log key signs nothing for the witness.
	edSigner, err := translog.NewLogSigner(k.Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	edHead, err := note.Sign(&note.Note{Text: f.log.text(t, 3, f.clk.ms())}, edSigner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.w.Cosign(edHead, nil); !errors.Is(err, ErrSignature) {
		t.Fatalf("head signed by the Ed25519 part of the log key: %v", err)
	}
	// A candidate with 16 hybrid cosignatures of witnesses with names of
	// 64 bytes, above MaxHeadNote: read by the hybrid witness.
	var extra []note.Signer
	for i := 0; i < MaxWitnesses; i++ {
		a := sha256.Sum256([]byte(fmt.Sprint("big ed ", i)))
		b := sha256.Sum256([]byte(fmt.Sprint("big ml ", i)))
		ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), b[:])
		if err != nil {
			t.Fatal(err)
		}
		s, err := translog.NewHybridWitnessSigner(fmt.Sprintf("%02d", i)+strings.Repeat("w", 62),
			&keys.HybridPrivateKey{Ed25519: ed25519.NewKeyFromSeed(a[:]), MLDSA: ml})
		if err != nil {
			t.Fatal(err)
		}
		extra = append(extra, s)
	}
	f.log.add(t, 1)
	big := f.log.sign(t, f.log.text(t, 4, f.clk.ms()), extra...)
	if len(big) <= translog.MaxHeadNote || len(big) > translog.MaxHeadNoteHybrid {
		t.Fatalf("candidate of %d bytes", len(big))
	}
	if _, err := f.w.Cosign(big, f.log.proof(t, 3, 4)); err != nil {
		t.Fatalf("hybrid candidate of %d bytes: %v", len(big), err)
	}
	tooBig := append(bytes.Clone(big), bytes.Repeat([]byte{'x'}, translog.MaxHeadNoteHybrid)...)
	if _, err := f.w.Cosign(tooBig, nil); !errors.Is(err, ErrProtocol) {
		t.Fatalf("candidate above MaxHeadNoteHybrid: %v", err)
	}
	// Polled over HTTP: the hybrid witness fetches the large candidate
	// (GET /head with the limit of its form) and posts its cosignature
	// (the test server accepts the post without verifying it).
	f.srv.setCandidate(big)
	f.srv.with(func(s *testServer) {
		s.cosignHook = func(w http.ResponseWriter) bool { plain(w, http.StatusOK, "stored\n"); return true }
	})
	if err := f.w.Poll(t.Context()); err != nil {
		t.Fatalf("poll of a hybrid candidate of %d bytes: %v", len(big), err)
	}
	if f.srv.postCount() != 1 || !bytes.HasPrefix(f.srv.lastPost(), []byte(f.log.text(t, 4, f.clk.ms()))) {
		t.Fatal("cosignature of the large candidate not posted")
	}

	// An Ed25519 witness refuses a head above MaxHeadNote for its size.
	e := newFixture(t)
	e.log.add(t, 1)
	eh := append(e.log.head(t, 1, e.clk.ms()), bytes.Repeat([]byte{'x'}, translog.MaxHeadNote)...)
	if _, err := e.w.Cosign(eh, nil); !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("Ed25519 witness, head above MaxHeadNote: %v", err)
	}
}

// longStoredHead appends a valid signature line of an unknown key of n
// bytes to the stored head of w: note.Open drops the line, so the note
// stays valid, but it is long.
func longStoredHead(t testing.TB, w *Witness, n int) {
	t.Helper()
	p := w.path(headExt)
	data := readFile(t, p)
	line := "— unknown.example/long " + base64.StdEncoding.EncodeToString(append([]byte{0x62, 0x62, 0x62, 0x62}, bytes.Repeat([]byte{0x62}, n)...)) + "\n"
	if err := os.WriteFile(p, append(data, line...), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestStoredHeadLimit (review 62-2 N4): the stored head is read with the
// limit of the form of the own key. A valid stored head above
// MaxHeadNote is ErrState for an Ed25519 witness (fail closed, the
// limit never comes from the size of the file) and is read back by a
// hybrid witness.
func TestStoredHeadLimit(t *testing.T) {
	f := newFixture(t)
	f.log.add(t, 3)
	if _, err := f.w.Cosign(f.log.head(t, 3, f.clk.ms()), nil); err != nil {
		t.Fatal(err)
	}
	longStoredHead(t, f.w, 20<<10)
	if n := len(readFile(t, f.w.path(headExt))); n <= translog.MaxHeadNote || n > translog.MaxHeadNoteHybrid {
		t.Fatalf("stored head of %d bytes", n)
	}
	f.w.Close()
	if _, err := New(f.config()); !errors.Is(err, ErrState) {
		t.Fatalf("Ed25519 witness, stored head above MaxHeadNote: %v", err)
	}

	h := hybridFixture(t)
	h.log.add(t, 3)
	if _, err := h.w.Cosign(h.log.head(t, 3, h.clk.ms()), nil); err != nil {
		t.Fatal(err)
	}
	longStoredHead(t, h.w, 20<<10)
	h.restart()
	if st := h.st(); st.Head == nil || st.Head.Size != 3 {
		t.Fatal("hybrid witness: stored head above MaxHeadNote not read back")
	}
}
