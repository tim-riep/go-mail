package translog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/tim-riep/go-mail/internal/envelope"
	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/store"
)

// Task 60 (P3b): the log state under a hybrid pin (3.5 rules 8 and 9,
// field 5 binding, D96 to D98). The hybrid test platform has a hybrid
// identity list, hybrid certificates, a hybrid log key and, since P6,
// hybrid witnesses (P3b used Ed25519 witnesses outside a pin).

func (p *tplat) hkey(t testing.TB, f func(uint32) (*keys.HybridPrivateKey, error), g uint32) *keys.HybridPrivateKey {
	t.Helper()
	k, err := f(g)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (p *tplat) hidentity(t testing.TB, g uint32) *keys.HybridPrivateKey {
	return p.hkey(t, p.root.HybridIdentityKey, g)
}

func (p *tplat) hingest(t testing.TB, g uint32) *keys.HybridPrivateKey {
	return p.hkey(t, p.root.HybridIngestKey, g)
}

func (p *tplat) hadmin(t testing.TB, g uint32) *keys.HybridPrivateKey {
	return p.hkey(t, p.root.HybridAdminKey, g)
}

// hids returns the hybrid identity list of generations 1 to n.
func (p *tplat) hids(t testing.TB, n uint32) []Identity {
	t.Helper()
	var out []Identity
	for g := uint32(1); g <= n; g++ {
		pub := p.hidentity(t, g).Public()
		out = append(out, Identity{Gen: g, Pub: pub.Ed25519, PubMLDSA: pub.MLDSA})
	}
	return out
}

// hcert returns a hybrid certificate of role and gen, signed by the
// hybrid identity generation idGen.
func (p *tplat) hcert(t testing.TB, role keys.Role, gen, idGen uint32, validFrom int64) []byte {
	t.Helper()
	k := p.hadmin(t, gen)
	if role == keys.RoleIngest {
		k = p.hingest(t, gen)
	}
	c, err := keys.NewHybridPlatformCert(p.hidentity(t, idGen), idGen, role, gen, k.Public(), validFrom)
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// hsucc returns the hybrid identity-<gen>.succ naming pub, signed by
// the hybrid identity generation gen-1.
func (p *tplat) hsucc(t testing.TB, gen uint32, pub *keys.HybridPublicKey, validFrom int64) []byte {
	t.Helper()
	s, err := keys.NewHybridPlatformSuccession(p.hidentity(t, gen-1), gen, pub, validFrom)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// newHybridEnv is newEnv on a hybrid platform: identity generations 1
// to idGen of the pin hybrid, admin-1 and ingest-1 hybrid in platform/
// and in the log, the log signing with the hybrid ingest key, one
// hybrid witness (since P6; P3b had an Ed25519 witness outside a pin,
// which checkWitnessSet now refuses under a hybrid pin). Use hOpenOp,
// hVerifier and hClient instead of openOp, verifier and client.
func newHybridEnv(t testing.TB, idGen uint32) *tenv {
	t.Helper()
	st, err := store.Init(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	e := &tenv{t: t, st: st, p: newPlat(t), idGen: idGen, ws: newHybridWitnesses(t, 1), min: 1, now: time.UnixMilli(t0)}
	e.op = hOpenOp(e)
	for _, c := range []struct {
		name string
		role keys.Role
	}{{"admin-1.cert", keys.RoleAdmin}, {"ingest-1.cert", keys.RoleIngest}} {
		data := e.p.hcert(t, c.role, 1, 1, t0-day)
		if err := st.WritePlatformFile(c.name, data); err != nil {
			t.Fatal(err)
		}
		e.mustAppend(KindPlatform, data)
	}
	e.signer = hLogSigner(e, 1)
	return e
}

func hOpenOp(e *tenv) Operator {
	e.t.Helper()
	var vs []note.Verifier
	for g := uint32(1); g <= 3; g++ {
		v, err := NewHybridLogVerifier(e.p.hingest(e.t, g).Public())
		if err != nil {
			e.t.Fatal(err)
		}
		vs = append(vs, v)
	}
	for _, w := range e.ws {
		vs = append(vs, w.verifier)
	}
	l, err := Open(Options{Store: e.st, Identities: e.p.hids(e.t, e.idGen), Revoked: e.rev, Known: note.VerifierList(vs...)})
	if err != nil {
		e.t.Fatal(err)
	}
	return l.(Operator)
}

func hLogSigner(e *tenv, g uint32) note.Signer {
	e.t.Helper()
	s, err := NewHybridLogSigner(e.p.hingest(e.t, g))
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

func hVerifier(e *tenv, ids []Identity) *Verifier {
	var wv []note.Verifier
	for _, w := range e.ws {
		wv = append(wv, w.verifier)
	}
	return &Verifier{Origin: testOrigin, Witnesses: wv, MinWitnesses: e.min, Identity: ids[len(ids)-1], Identities: ids,
		Revoked: e.rev, Now: func() time.Time { return e.now }}
}

func hClient(e *tenv) (*fileLog, *Verifier) {
	e.t.Helper()
	v := hVerifier(e, e.p.hids(e.t, e.idGen))
	l, err := Open(Options{Store: e.st, Verifier: v, IndexFile: filepath.Join(e.t.TempDir(), "index.json")})
	if err != nil {
		e.t.Fatal(err)
	}
	return l.(*fileLog), v
}

// mkEpoch2 is mkEpoch for suite 2, signed in hybrid form by the hybrid
// identity of signer.
func mkEpoch2(t testing.TB, mbx store.ID, n uint32, prev []byte, signer *tuser, gen uint32, members []store.Member, begin int64) []byte {
	t.Helper()
	kem := func() hpke.PublicKey {
		k, err := hpke.MLKEM768X25519().NewPrivateKey(randBytes(t, 32))
		if err != nil {
			t.Fatal(err)
		}
		return k.PublicKey()
	}
	e := &store.Epoch{MailboxID: mbx, Number: n, Begin: begin, Reason: store.ReasonRegular, Suite: envelope.Suite2,
		ContentHybridPub: kem(), MetaHybridPub: kem(), Members: members, SignerID: signer.id, SignerGen: gen}
	if n > 1 {
		e.PrevHash = store.EpochHash(prev)
	}
	id, err := signer.root.HybridIdentityKey(gen)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SignHybrid(id); err != nil {
		t.Fatal(err)
	}
	b, err := e.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func randBytes(t testing.TB, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// haddr returns an address assignment signed in hybrid form by admin.
func haddr(t testing.TB, a string, mbx store.ID, validFrom int64, adminGen uint32, admin *keys.HybridPrivateKey) []byte {
	t.Helper()
	as := &store.AddressAssignment{Address: a, MailboxID: mbx, ValidFrom: validFrom, AdminGen: adminGen}
	if err := as.SignHybrid(admin); err != nil {
		t.Fatal(err)
	}
	b, err := as.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// otherMLDSA returns an ML-DSA-65 key that belongs to none of the test
// platforms.
func otherMLDSA(t testing.TB, label string) *mldsa.PublicKey {
	t.Helper()
	s := sha256.Sum256([]byte("translog test mldsa65 " + label))
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), s[:])
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}

func wantForm(t testing.TB, what string, err error) {
	t.Helper()
	if !errors.Is(err, ErrForm) || !errors.Is(err, ErrOrder) || errClass(err) != "order" {
		t.Fatalf("%s: %v (class %q), want ErrForm, class order", what, err, errClass(err))
	}
}

// TestAnchorHashGolden: the fingerprint of every pin without ML-DSA keys
// is byte for byte the one from before version 1.5 (values computed on
// the base of task 60 before any change); a hybrid pin binds its ML-DSA
// keys (D98), so a pin that differs only in them or only in the form has
// another fingerprint.
func TestAnchorHashGolden(t *testing.T) {
	ids := []Identity{{Gen: 1, Pub: bytes.Repeat([]byte{0x11}, 32)}, {Gen: 2, Pub: bytes.Repeat([]byte{0x22}, 32)}}
	rev := []Revoked{{Role: 0, Gen: 1, AtSize: 7, AtTime: 1800000000001}, {Role: 2, Gen: 3, AtSize: 9, AtTime: 1800000000002}}
	for _, c := range []struct {
		ids  []Identity
		rev  []Revoked
		want string
	}{
		{ids, nil, "64d33db17103c08a46e2b7d89ae608491c00fafeddb96440adfd599a69a9cf55"},
		{ids, rev, "1c3fb4298c759df25e157fa06491535730e830a2008c151862334d5ba03dfeb7"},
		{ids[:1], nil, "f3bcaf26b6f024a4f0bcd6036c217c0ba259545493d0450d6bba0c80bfe1c65b"},
	} {
		if h := anchorHash(c.ids, c.rev); hex.EncodeToString(h[:]) != c.want {
			t.Fatalf("anchorHash of %d identities, %d revoked: %x, want %s", len(c.ids), len(c.rev), h, c.want)
		}
	}
	m1, m2, m3 := otherMLDSA(t, "1"), otherMLDSA(t, "2"), otherMLDSA(t, "3")
	hyb := []Identity{{Gen: 1, Pub: ids[0].Pub, PubMLDSA: m1}, {Gen: 2, Pub: ids[1].Pub, PubMLDSA: m2}}
	h := anchorHash(hyb, rev)
	if h == anchorHash(ids, rev) {
		t.Fatal("a hybrid pin has the fingerprint of its Ed25519 parts")
	}
	// The hash input of a hybrid pin, built here from PLAN 2.7 and D98:
	// the input of the Ed25519 parts (identities, then field 7 with its
	// separator and count), then the separator
	// "\x00gomail/v1/translog-anchor-mldsa\x00" and the ML-DSA-65 keys of
	// the identities in list order, each 1,952 bytes.
	input := func(ids []Identity, rev []Revoked) []byte {
		b := []byte("gomail/v1/translog-anchor\x00")
		for _, id := range ids {
			b = binary.BigEndian.AppendUint32(b, id.Gen)
			b = append(b, id.Pub...)
		}
		if len(rev) > 0 {
			b = append(b, "\x00gomail/v1/translog-revoked\x00"...)
			b = binary.BigEndian.AppendUint32(b, uint32(len(rev)))
			for _, r := range rev {
				b = append(b, r.Role)
				b = binary.BigEndian.AppendUint32(b, r.Gen)
				b = binary.BigEndian.AppendUint64(b, uint64(r.AtSize))
				b = binary.BigEndian.AppendUint64(b, uint64(r.AtTime))
			}
		}
		if ids[0].PubMLDSA != nil {
			b = append(b, "\x00gomail/v1/translog-anchor-mldsa\x00"...)
			for _, id := range ids {
				k := id.PubMLDSA.Bytes()
				if len(k) != 1952 {
					t.Fatal("ML-DSA-65 key length")
				}
				b = append(b, k...)
			}
		}
		return b
	}
	for _, c := range []struct {
		ids []Identity
		rev []Revoked
	}{{ids, nil}, {ids, rev}, {hyb, nil}, {hyb, rev}, {hyb[:1], nil}} {
		if anchorHash(c.ids, c.rev) != sha256.Sum256(input(c.ids, c.rev)) {
			t.Fatalf("anchorHash of %d identities (hybrid %v), %d revoked differs from PLAN 2.7/D98", len(c.ids), c.ids[0].PubMLDSA != nil, len(c.rev))
		}
	}
	changed := []Identity{hyb[0], {Gen: 2, Pub: ids[1].Pub, PubMLDSA: m3}}
	if anchorHash(changed, rev) == h || anchorHash(changed, nil) == anchorHash(hyb, nil) {
		t.Fatal("a pin that differs only in one ML-DSA key has the same fingerprint")
	}
	swapped := []Identity{{Gen: 1, Pub: ids[0].Pub, PubMLDSA: m2}, {Gen: 2, Pub: ids[1].Pub, PubMLDSA: m1}}
	if anchorHash(swapped, rev) == h {
		t.Fatal("ML-DSA keys out of order give the same fingerprint")
	}
	if anchorHash(hyb, rev) != h {
		t.Fatal("anchorHash not deterministic")
	}
}

// TestHybridLog: under a hybrid pin the operator admits hybrid users,
// suite-2 epochs, hybrid certificates and successions and hybrid
// address assignments; a client opens heads signed by the hybrid log
// key (Ed25519 witnesses outside the pin), audits them, and its Check
// methods and Lookup answer from the index.
func TestHybridLog(t *testing.T) {
	e := newHybridEnv(t, 1)
	u, v := newUser(t), newUser(t)
	mbx := newMbx(t)
	e.mustAppend(KindUser, hybridUserRec(t, u, 1))
	e.mustAppend(KindUser, hybridUserRec(t, v, 1))
	e1 := mkEpoch2(t, mbx, 1, nil, u, 1, []store.Member{member(u, 1), member(v, 1)}, t0)
	e.mustAppend(KindEpoch, e1)
	e.mustAppend(KindUser, hybridUserRec(t, u, 2))
	e2 := mkEpoch2(t, mbx, 2, e1, u, 2, []store.Member{member(u, 2), member(v, 1)}, t0+1)
	e.mustAppend(KindEpoch, e2)
	e.mustAppend(KindAddress, haddr(t, "a@example.org", mbx, t0, 1, e.p.hadmin(t, 1)))
	succ := e.p.hsucc(t, 2, e.p.hidentity(t, 2).Public(), t0)
	if err := e.st.WritePlatformFile("identity-2.succ", succ); err != nil {
		t.Fatal(err)
	}
	e.mustAppend(KindPlatform, succ)
	admin2 := e.p.hcert(t, keys.RoleAdmin, 2, 2, t0+day)
	e.mustAppend(KindPlatform, admin2)
	if inv := e.op.(*operatorLog).Invalid(); len(inv) != 0 {
		t.Fatalf("invalid entries %v", inv)
	}
	// The operator reads its own index again (the hybrid fields survive
	// the encoding of the state).
	e.op = hOpenOp(e)
	if inv := e.op.(*operatorLog).Invalid(); len(inv) != 0 {
		t.Fatalf("invalid entries after reopening %v", inv)
	}

	e.head()
	c, _ := hClient(e)
	if _, err := c.Refresh(e.now); err != nil {
		t.Fatal(err)
	}
	if inv := c.Invalid(); len(inv) != 0 {
		t.Fatalf("client invalid entries %v", inv)
	}
	if err := c.CheckUser(u.id, hybridUserRec(t, u, 2)); err != nil {
		t.Fatal(err)
	}
	if err := c.CheckUser(u.id, hybridUserRec(t, u, 1)); !errors.Is(err, ErrSuperseded) {
		t.Fatalf("CheckUser of the superseded entry: %v", err)
	}
	if err := c.CheckEpoch(mbx, 2, e2); err != nil {
		t.Fatal(err)
	}
	if err := c.CheckAddress("a@example.org", mbx, t0+5); err != nil {
		t.Fatal(err)
	}
	if err := c.CheckPlatform("admin-2.cert", admin2); err != nil {
		t.Fatal(err)
	}
	if err := c.CheckPlatform("identity-2.succ", succ); err != nil {
		t.Fatal(err)
	}
	// Epoch 1, signed by generation 1 of u before the entry that revokes
	// it, stays valid (2.2 rule 4).
	if err := c.CheckRevokedSignature(u.id, 1, e1); err != nil {
		t.Fatal(err)
	}
	if es, err := c.Lookup(KindUser, u.id[:]); err != nil || len(es) != 2 {
		t.Fatalf("Lookup: %v %v", es, err)
	}
	// The log keys of the client are hybrid verifiers: the key hash of
	// the hybrid note key, not that of the Ed25519 part.
	ed, err := NewLogVerifier(e.p.hingest(t, 1).Public().Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	hv, err := NewHybridLogVerifier(e.p.hingest(t, 1).Public())
	if err != nil {
		t.Fatal(err)
	}
	cands := c.candidates(c.ref)
	if len(cands) != 1 || cands[0].key.Verifier.KeyHash() != hv.KeyHash() || cands[0].key.Verifier.KeyHash() == ed.KeyHash() {
		t.Fatalf("candidates %v", cands)
	}

	// The index of a hybrid pin has stateVersion 2 and the anchor of
	// the hybrid list; read for an Ed25519 list of the same keys it is
	// refused (the forms of users, certificates and successions).
	data, err := os.ReadFile(c.opts.IndexFile)
	if err != nil {
		t.Fatal(err)
	}
	s, err := unmarshalState(data, c.f, c.ids, nil)
	if err != nil || s.Anchor != anchorHash(e.p.hids(t, 1), nil) || s.Version != 2 {
		t.Fatalf("hybrid index: %v", err)
	}
	var edIDs []Identity
	for _, id := range c.ids {
		edIDs = append(edIDs, Identity{Gen: id.Gen, Pub: id.Pub})
	}
	if _, err := unmarshalState(data, c.f, edIDs, nil); !errors.Is(err, ErrConsistency) {
		t.Fatalf("hybrid index read for an Ed25519 pin: %v", err)
	}
	old := bytes.Replace(data, []byte(`"version":2`), []byte(`"version":1`), 1)
	if bytes.Equal(old, data) {
		t.Fatal("index without version 2")
	}
	if _, err := unmarshalState(old, c.f, c.ids, nil); !errors.Is(err, ErrConsistency) {
		t.Fatalf("index of stateVersion 1: %v", err)
	}
}

// TestHybridLogRejectsEd25519Form: under a hybrid pin every entry of
// the Ed25519 form is invalid (3.5 rule 9, ErrForm), checked before any
// signature: users without field 5, epochs of suite 1 (even by a hybrid
// user), Ed25519 certificates and successions signed by the Ed25519 part
// of a pinned identity; an address assignment signed with the Ed25519
// part of the hybrid admin key fails its signature (ErrOrder,
// keys.ErrForm).
func TestHybridLogRejectsEd25519Form(t *testing.T) {
	e := newHybridEnv(t, 1)
	u := newUser(t)
	mbx := newMbx(t)
	e.mustAppend(KindUser, hybridUserRec(t, u, 1))

	_, err := e.op.Append(KindUser, newUser(t).rec(t, 1))
	wantForm(t, "Ed25519 user under a hybrid pin", err)
	if !strings.Contains(err.Error(), "Ed25519 user under hybrid pin") {
		t.Fatal(err)
	}
	// Suite 1, signed by the Ed25519 part of the hybrid identity of u.
	content := mkEpoch(t, mbx, 1, nil, u, 1, []store.Member{member(u, 1)}, t0)
	_, err = e.op.Append(KindEpoch, content)
	wantForm(t, "suite-1 epoch under a hybrid pin", err)

	id1 := e.p.hidentity(t, 1)
	edCert, err := keys.NewPlatformCert(id1.Ed25519, 1, keys.RoleAdmin, 2, e.p.hadmin(t, 2).Public().Ed25519, t0)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := edCert.Encode()
	_, err = e.op.Append(KindPlatform, b)
	wantForm(t, "Ed25519 certificate under a hybrid pin", err)

	edSucc, err := keys.NewPlatformSuccession(id1.Ed25519, 2, e.p.hidentity(t, 2).Public().Ed25519, t0)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = edSucc.Encode()
	_, err = e.op.Append(KindPlatform, b)
	wantForm(t, "Ed25519 succession under a hybrid pin", err)

	// The Ed25519 part of the hybrid admin key signs an assignment of
	// the old form: its admin certificate is hybrid, the signature is
	// checked in that form and fails (3.5 rule 8).
	as := &store.AddressAssignment{Address: "a@example.org", MailboxID: mbx, ValidFrom: t0, AdminGen: 1}
	if err := as.Sign(e.p.hadmin(t, 1).Ed25519); err != nil {
		t.Fatal(err)
	}
	b, err = as.Encode()
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.op.Append(KindAddress, b)
	if !errors.Is(err, ErrOrder) || !errors.Is(err, keys.ErrForm) || errClass(err) != "order" || !strings.Contains(err.Error(), "admin signature") {
		t.Fatalf("Ed25519 assignment by the Ed25519 part of a hybrid admin: %v", err)
	}
	// A hybrid certificate signed by a key whose ML-DSA part is not the
	// pinned one fails its signature (both parts count).
	wrong := &keys.HybridPrivateKey{Ed25519: id1.Ed25519, MLDSA: e.p.hidentity(t, 2).MLDSA}
	hc, err := keys.NewHybridPlatformCert(wrong, 1, keys.RoleAdmin, 2, e.p.hadmin(t, 2).Public(), t0)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = hc.Encode()
	if _, err := e.op.Append(KindPlatform, b); !errors.Is(err, ErrOrder) || !errors.Is(err, keys.ErrSignature) {
		t.Fatalf("certificate under another ML-DSA identity key: %v", err)
	}
	// The hybrid forms are still admitted afterwards.
	e.mustAppend(KindEpoch, mkEpoch2(t, mbx, 1, nil, u, 1, []store.Member{member(u, 1)}, t0))
	e.mustAppend(KindAddress, haddr(t, "a@example.org", mbx, t0, 1, e.p.hadmin(t, 1)))
	e.mustAppend(KindPlatform, e.p.hcert(t, keys.RoleAdmin, 2, 1, t0))
}

// TestEd25519LogRejectsHybridForm: under a pin without ML-DSA keys an
// epoch of suite 2 and a hybrid certificate are invalid (ErrForm, class
// "order"), and an address assignment with a hybrid signature beside the
// Ed25519 admin key fails its signature in class "order" (task 60, the
// class of Rev-59-1 H3 decided: the verdict depends on the anchor).
func TestEd25519LogRejectsHybridForm(t *testing.T) {
	e := newEnv(t, 1, 1)
	u := newUser(t)
	mbx := newMbx(t)
	e.mustAppend(KindUser, u.rec(t, 1))
	// Suite 2, its hybrid signature made with the Ed25519 identity of
	// u and some ML-DSA key: the suite is refused before the signature.
	ep := &store.Epoch{MailboxID: mbx, Number: 1, Begin: t0, Reason: store.ReasonRegular, Suite: envelope.Suite2,
		Members: []store.Member{member(u, 1)}, SignerID: u.id, SignerGen: 1}
	for _, k := range []*hpke.PublicKey{&ep.ContentHybridPub, &ep.MetaHybridPub} {
		pk, err := hpke.MLKEM768X25519().NewPrivateKey(randBytes(t, 32))
		if err != nil {
			t.Fatal(err)
		}
		*k = pk.PublicKey()
	}
	if err := ep.SignHybrid(&keys.HybridPrivateKey{Ed25519: u.identity(t, 1), MLDSA: e.p.hidentity(t, 1).MLDSA}); err != nil {
		t.Fatal(err)
	}
	b, err := ep.Encode()
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.op.Append(KindEpoch, b)
	wantForm(t, "suite-2 epoch under an Ed25519 pin", err)
	if !strings.Contains(err.Error(), "suite 2 under Ed25519 pin") {
		t.Fatal(err)
	}
	hc, err := keys.NewHybridPlatformCert(&keys.HybridPrivateKey{Ed25519: e.p.identity(t, 1), MLDSA: e.p.hidentity(t, 1).MLDSA},
		1, keys.RoleAdmin, 2, e.p.hadmin(t, 2).Public(), t0)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = hc.Encode()
	_, err = e.op.Append(KindPlatform, b)
	wantForm(t, "hybrid certificate under an Ed25519 pin", err)
	hs, err := keys.NewHybridPlatformSuccession(&keys.HybridPrivateKey{Ed25519: e.p.identity(t, 1), MLDSA: e.p.hidentity(t, 1).MLDSA},
		2, e.p.hidentity(t, 2).Public(), t0)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = hs.Encode()
	_, err = e.op.Append(KindPlatform, b)
	wantForm(t, "hybrid succession under an Ed25519 pin", err)
	// An assignment with a 3,373-byte signature whose Ed25519 part is
	// the admin's valid Ed25519 signature.
	b = haddr(t, "a@example.org", mbx, t0, 1, &keys.HybridPrivateKey{Ed25519: e.p.admin(t, 1), MLDSA: e.p.hadmin(t, 1).MLDSA})
	_, err = e.op.Append(KindAddress, b)
	if !errors.Is(err, ErrOrder) || !errors.Is(err, keys.ErrForm) || errClass(err) != "order" {
		t.Fatalf("hybrid assignment under an Ed25519 admin: %v (class %q)", err, errClass(err))
	}
}

// TestHybridUserField5Binding (S16): a later user.rec of a hybrid user
// names the same ML-DSA root key (field 5) as the first; one that
// changes only field 5 is invalid (ErrOrder) with its own message,
// before the comparison of the certificates.
func TestHybridUserField5Binding(t *testing.T) {
	e := newHybridEnv(t, 1)
	u := newUser(t)
	e.mustAppend(KindUser, hybridUserRec(t, u, 1))
	root, err := u.root.HybridRootKey()
	if err != nil {
		t.Fatal(err)
	}
	other := newUser(t)
	oroot, err := other.root.HybridRootKey()
	if err != nil {
		t.Fatal(err)
	}
	mixed := &keys.HybridPrivateKey{Ed25519: root.Ed25519, MLDSA: oroot.MLDSA}
	su := &store.User{ID: u.id, RootPub: root.Public().Ed25519, RootMLDSAPub: mixed.MLDSA.PublicKey()}
	for g := uint32(1); g <= 2; g++ {
		id, _ := u.root.HybridIdentityKey(g)
		uw, _ := u.root.UnwrapKey(g)
		uh, _ := u.root.UnwrapKeyHybrid(g)
		c, err := keys.NewHybridGenerationCert(mixed, g, id.Public(), uw.PublicKey(), uh.PublicKey(), t0)
		if err != nil {
			t.Fatal(err)
		}
		su.Generations = append(su.Generations, c)
	}
	if err := su.SignHybrid(mixed); err != nil {
		t.Fatal(err)
	}
	b, err := su.Encode()
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.op.Append(KindUser, b)
	if !errors.Is(err, ErrOrder) || errors.Is(err, ErrForm) || !strings.Contains(err.Error(), "another ML-DSA root key") {
		t.Fatalf("user entry with another field 5: %v", err)
	}
	e.mustAppend(KindUser, hybridUserRec(t, u, 2))
}

// TestHybridSuccessionMLDSA: a succession of a generation in the pinned
// list must name both parts of the pinned key; one that differs only in
// the ML-DSA key contradicts the pin (ErrMismatch), in Append and in
// CheckPlatform.
func TestHybridSuccessionMLDSA(t *testing.T) {
	e := newHybridEnv(t, 2)
	pub := &keys.HybridPublicKey{Ed25519: e.p.hidentity(t, 2).Public().Ed25519, MLDSA: otherMLDSA(t, "succ")}
	b := e.p.hsucc(t, 2, pub, t0)
	if _, err := e.op.Append(KindPlatform, b); !errors.Is(err, ErrMismatch) {
		t.Fatalf("succession with another ML-DSA key: %v", err)
	}
	if err := e.op.CheckPlatform("identity-2.succ", b); !errors.Is(err, ErrMismatch) {
		t.Fatalf("CheckPlatform of a succession with another ML-DSA key: %v", err)
	}
	e.mustAppend(KindPlatform, e.p.hsucc(t, 2, e.p.hidentity(t, 2).Public(), t0))
}

// TestHybridCandidatesForm: under a hybrid pin a certificate or
// succession in platform/ of the Ed25519 form yields no log key, even
// when the Ed25519 part of a pinned identity signed it; a hybrid one
// does. A head signed by the Ed25519 part of the hybrid ingest key does
// not open.
func TestHybridCandidatesForm(t *testing.T) {
	e := newHybridEnv(t, 1)
	e.head()
	c, _ := hClient(e)
	if _, err := c.Refresh(e.now); err != nil {
		t.Fatal(err)
	}
	gens := func() []uint32 {
		var out []uint32
		for _, x := range c.candidates(c.ref) {
			out = append(out, x.key.Gen)
		}
		return out
	}
	id1 := e.p.hidentity(t, 1)
	edIngest, err := keys.NewPlatformCert(id1.Ed25519, 1, keys.RoleIngest, 2, e.p.hingest(t, 2).Public().Ed25519, t0)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := edIngest.Encode()
	if err := e.st.WritePlatformFile("ingest-2.cert", b); err != nil {
		t.Fatal(err)
	}
	// An Ed25519 succession to generation 2 and an Ed25519 ingest
	// certificate of generation 3 issued by it.
	edSucc, err := keys.NewPlatformSuccession(id1.Ed25519, 2, e.p.identity(t, 2).Public().(ed25519.PublicKey), t0)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = edSucc.Encode()
	if err := e.st.WritePlatformFile("identity-2.succ", b); err != nil {
		t.Fatal(err)
	}
	edIngest3, err := keys.NewPlatformCert(e.p.identity(t, 2), 2, keys.RoleIngest, 3, e.p.ingest(t, 3).Public().(ed25519.PublicKey), t0)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = edIngest3.Encode()
	if err := e.st.WritePlatformFile("ingest-3.cert", b); err != nil {
		t.Fatal(err)
	}
	if g := gens(); len(g) != 1 || g[0] != 1 {
		t.Fatalf("candidates of generations %v, want only 1", g)
	}
	// The hybrid forms are taken over (a succession from platform/ in
	// a chain from the pinned list, and certificates).
	for _, n := range []string{"ingest-2.cert", "identity-2.succ", "ingest-3.cert"} {
		if err := os.Remove(e.path("platform/" + n)); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.st.WritePlatformFile("ingest-2.cert", e.p.hcert(t, keys.RoleIngest, 2, 1, t0)); err != nil {
		t.Fatal(err)
	}
	if err := e.st.WritePlatformFile("identity-2.succ", e.p.hsucc(t, 2, e.p.hidentity(t, 2).Public(), t0)); err != nil {
		t.Fatal(err)
	}
	if err := e.st.WritePlatformFile("ingest-3.cert", e.p.hcert(t, keys.RoleIngest, 3, 2, t0)); err != nil {
		t.Fatal(err)
	}
	if g := gens(); len(g) != 3 {
		t.Fatalf("candidates of generations %v, want 1, 2 and 3", g)
	}
	// A head signed by the Ed25519 part of the hybrid ingest key, with
	// the witness: the log signature is unknown, the head does not open.
	e.now = e.now.Add(time.Minute)
	ed, err := NewLogSigner(e.p.hingest(t, 1).Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	e.mustAppend(KindUser, hybridUserRec(t, newUser(t), 1))
	h := e.headOf(e.now.UnixMilli())
	e.publish(h, ed, e.ws[0].signer)
	if _, err := c.Refresh(e.now); !errors.Is(err, ErrHead) {
		t.Fatalf("head signed by the Ed25519 part of the hybrid log key: %v", err)
	}
	// Signed by the hybrid log key it opens.
	e.publish(h, e.signer, e.ws[0].signer)
	if _, err := c.Refresh(e.now); err != nil {
		t.Fatal(err)
	}
}

// TestHybridIndexRebuiltOnMLDSA: a client index is discarded and rebuilt
// when the pin differs only in an ML-DSA key (the anchor binds it, D98).
func TestHybridIndexRebuiltOnMLDSA(t *testing.T) {
	e := newHybridEnv(t, 2)
	e.head()
	c, v := hClient(e)
	if _, err := c.Refresh(e.now); err != nil {
		t.Fatal(err)
	}
	idx := c.opts.IndexFile
	anchor := func() tlog.Hash {
		data, err := os.ReadFile(idx)
		if err != nil {
			t.Fatal(err)
		}
		var s struct{ Anchor tlog.Hash }
		if err := json.Unmarshal(data, &s); err != nil {
			t.Fatal(err)
		}
		return s.Anchor
	}
	ids := e.p.hids(t, 2)
	if anchor() != anchorHash(ids, nil) {
		t.Fatal("index anchor")
	}
	// Generation 2 (the pin's current one, which issued nothing in the
	// log) with another ML-DSA key: the Ed25519 parts are unchanged.
	ids2 := e.p.hids(t, 2)
	ids2[1].PubMLDSA = otherMLDSA(t, "gen2")
	nv := hVerifier(e, ids2)
	nv.Last = v.Last
	l, err := Open(Options{Store: e.st, Verifier: nv, IndexFile: idx})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Lookup(KindPlatform, []byte("ingest-1.cert")); err != nil {
		t.Fatal(err)
	}
	if a := anchor(); a != anchorHash(ids2, nil) || a == anchorHash(ids, nil) {
		t.Fatal("index not rebuilt for a pin that differs only in an ML-DSA key")
	}
	// Back to the pinned keys: rebuilt again, with the anchor of before.
	nv = hVerifier(e, ids)
	nv.Last = v.Last
	if _, err := Open(Options{Store: e.st, Verifier: nv, IndexFile: idx}); err != nil {
		t.Fatal(err)
	}
	if anchor() != anchorHash(ids, nil) {
		t.Fatal("index not rebuilt for the original pin")
	}
}

// TestCheckIdentitiesForm: an identity list is all hybrid or not at all
// and of the form of the current identity (field 9), with distinct
// ML-DSA keys and its last element equal to the current one in both
// parts.
func TestCheckIdentitiesForm(t *testing.T) {
	p := newPlat(t)
	h := p.hids(t, 2)
	if err := CheckIdentities(h, h[1]); err != nil {
		t.Fatal(err)
	}
	edCur := Identity{Gen: 2, Pub: h[1].Pub}
	mixed := []Identity{{Gen: 1, Pub: h[0].Pub}, h[1]}
	other := h[1]
	other.PubMLDSA = otherMLDSA(t, "cur")
	dup := []Identity{h[0], {Gen: 2, Pub: h[1].Pub, PubMLDSA: h[0].PubMLDSA}}
	for name, c := range map[string]struct {
		list []Identity
		cur  Identity
		form bool
	}{
		"hybrid list, Ed25519 current": {h, edCur, true},
		"Ed25519 list, hybrid current": {[]Identity{{Gen: 1, Pub: h[0].Pub}, edCur}, h[1], true},
		"mixed list":                   {mixed, h[1], true},
		"current with another ML-DSA":  {h, other, false},
		"repeated ML-DSA key":          {dup, dup[1], false},
		"last differs only in ML-DSA":  {[]Identity{h[0], other}, h[1], false},
	} {
		err := CheckIdentities(c.list, c.cur)
		if !errors.Is(err, ErrPin) || errors.Is(err, keys.ErrForm) != c.form {
			t.Fatalf("%s: %v (keys.ErrForm expected: %v)", name, err, c.form)
		}
	}
	// IdentityKey gives no Ed25519 key of a hybrid identity; the full
	// key comes from IdentitySignerKey.
	if _, ok := IdentityKey(h, 1); ok {
		t.Fatal("IdentityKey returns the Ed25519 part of a hybrid identity")
	}
	if k, ok := IdentitySignerKey(h, 1); !ok || !k.IsHybrid() || !k.Ed25519.Equal(h[0].Pub) || !k.MLDSA.Equal(h[0].PubMLDSA) {
		t.Fatal("IdentitySignerKey of a hybrid identity")
	}
	ed := p.ids(t, 1)
	if k, ok := IdentityKey(ed, 1); !ok || !k.Equal(ed[0].Pub) {
		t.Fatal("IdentityKey of an Ed25519 identity")
	}
	if k, ok := IdentitySignerKey(ed, 1); !ok || k.IsHybrid() || !k.Ed25519.Equal(ed[0].Pub) {
		t.Fatal("IdentitySignerKey of an Ed25519 identity")
	}
	if _, ok := IdentitySignerKey(h, 3); ok {
		t.Fatal("IdentitySignerKey above the list")
	}
}

// TestHybridWitnessRefused (P3b, adapted by P6): a witness entry with an
// ML-DSA key gives only a hybrid verifier, never one of its Ed25519 part
// (its key hash is not that of the Ed25519 verifier); an entry without
// ML-DSA key gives the Ed25519 verifier as before.
func TestHybridWitnessRefused(t *testing.T) {
	pub := newWitnesses(t, 1)[0].pub
	w, err := NewWitnessVerifier("w", pub)
	if err != nil {
		t.Fatal(err)
	}
	hv, err := NewWitnessEntryVerifier("w", pub, otherMLDSA(t, "w"))
	if err != nil {
		t.Fatal(err)
	}
	if hv.KeyHash() == w.KeyHash() {
		t.Fatal("hybrid witness entry gave a verifier of its Ed25519 part")
	}
	v, err := NewWitnessEntryVerifier("w", pub, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v.KeyHash() != w.KeyHash() {
		t.Fatal("NewWitnessEntryVerifier of an Ed25519 witness")
	}
}

// TestHybridNoteKey: the hybrid log key of a head (2.7, D98): algorithm
// byte 0xff, the identifier, both keys; the key hash over name, newline
// and that key; the signature line the key hash and the hybrid signature
// under keys.DomainNote. A note signed with the hybrid key opens only
// with the hybrid verifier; a flipped bit in either part fails.
func TestHybridNoteKey(t *testing.T) {
	p := newPlat(t)
	k := p.hingest(t, 1)
	pub := k.Public()
	want := append([]byte{0xff}, "gomail/v1/note/ed25519-mldsa65"...)
	want = append(append(want, pub.Ed25519...), pub.MLDSA.Bytes()...)
	if got := noteHybridKey(pub); !bytes.Equal(got, want) || len(got) != NoteHybridKeySize || NoteHybridKeySize != 2015 {
		t.Fatal("hybrid note key")
	}
	sum := sha256.Sum256(append([]byte(LogSignerName+"\n"), want...))
	v, err := NewHybridLogVerifier(pub)
	if err != nil {
		t.Fatal(err)
	}
	if v.KeyHash() != binary.BigEndian.Uint32(sum[:4]) || v.Name() != LogSignerName {
		t.Fatal("key hash of the hybrid note key")
	}
	if vf, err := NewLogVerifierFor(keys.SignerKey{Ed25519: pub.Ed25519, MLDSA: pub.MLDSA}); err != nil || vf.KeyHash() != v.KeyHash() {
		t.Fatal("NewLogVerifierFor of a hybrid key")
	}
	ev, err := NewLogVerifier(pub.Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	if vf, err := NewLogVerifierFor(keys.SignerKey{Ed25519: pub.Ed25519}); err != nil || vf.KeyHash() != ev.KeyHash() || ev.KeyHash() == v.KeyHash() {
		t.Fatal("NewLogVerifierFor of an Ed25519 key")
	}
	s, err := NewHybridLogSigner(k)
	if err != nil {
		t.Fatal(err)
	}
	h := &Head{Origin: testOrigin, Size: 1, Hash: [32]byte{1}, Time: t0}
	msg := sign(t, h, s)
	n, err := note.Open(msg, note.VerifierList(v))
	if err != nil || len(n.Sigs) != 1 {
		t.Fatal(err)
	}
	text, _ := h.Text()
	sig, err := keys.SignHybrid(k, keys.DomainNote, text)
	if err != nil {
		t.Fatal(err)
	}
	line := make([]byte, 4, 4+len(sig))
	binary.BigEndian.PutUint32(line, v.KeyHash())
	if !strings.Contains(string(msg), "— "+LogSignerName+" "+base64.StdEncoding.EncodeToString(append(line, sig...))+"\n") {
		t.Fatal("signature line of the hybrid key")
	}
	if len(msg) > MaxHeadNote {
		t.Fatal("hybrid head above MaxHeadNote")
	}
	// The Ed25519 verifier of the same name does not know the key.
	if _, err := note.Open(msg, note.VerifierList(ev)); err == nil {
		t.Fatal("hybrid head opened by the Ed25519 verifier")
	}
	for _, pos := range []int{0, 63, 64, len(sig) - 1} {
		if v.Verify(text, flip(sig, pos)) {
			t.Fatalf("signature with bit %d flipped verifies", pos)
		}
	}
	if v.Verify(text, sig[:64]) || v.Verify(text, ed25519.Sign(k.Ed25519, text)) {
		t.Fatal("Ed25519 signature accepted by the hybrid verifier")
	}
	if _, err := s.Sign([]byte("a\x00b")); !errors.Is(err, ErrHead) {
		t.Fatalf("NUL: %v", err)
	}
	if _, err := NewHybridLogSigner(&keys.HybridPrivateKey{Ed25519: k.Ed25519}); !errors.Is(err, ErrHead) {
		t.Fatalf("hybrid signer without ML-DSA key: %v", err)
	}
}

// TestHybridHeadVector: test data of a hybrid head of the log (Entwurf
// P3b): a head signed by the hybrid ingest key 1 of a fixed platform seed
// (deterministic: Ed25519 and ML-DSA-65 SignDeterministic) is fixed byte
// for byte, its note key and signature line included.
func TestHybridHeadVector(t *testing.T) {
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
	h := &Head{Origin: testOrigin, Size: 3, Hash: sha256.Sum256([]byte("task 60")), Time: t0}
	msg := sign(t, h, s)
	v, err := NewHybridLogVerifier(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := note.Open(msg, note.VerifierList(v)); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(msg)
	t.Logf("key hash %08x, note %d bytes, SHA-256 %x", v.KeyHash(), len(msg), sum)
	const wantHash, wantSum = "c3ea371e", "ba21a6597347e5a0c97d13f5773c795f90db2938d57f3e8641f208fd54ef303b"
	if got := hex.EncodeToString(binary.BigEndian.AppendUint32(nil, v.KeyHash())); got != wantHash {
		t.Fatalf("key hash %s, want %s", got, wantHash)
	}
	if hex.EncodeToString(sum[:]) != wantSum {
		t.Fatalf("hybrid head %x, want %s", sum, wantSum)
	}
}

func flip(b []byte, pos int) []byte {
	c := bytes.Clone(b)
	c[pos] ^= 1
	return c
}

// TestAnchorFromHybridPin: AnchorFromPin carries field 3 of every
// identity; a pin without ML-DSA keys gives the Ed25519 anchor of before.
func TestAnchorFromHybridPin(t *testing.T) {
	p := newPlat(t)
	h := p.hids(t, 2)
	w := newWitnesses(t, 1)[0]
	wk := p.hingest(t, 9).Public()
	sp := &store.PlatformPin{Gen: 2, Pub: h[1].Pub, PubMLDSA: h[1].PubMLDSA, Origin: testOrigin, MinWitnesses: 1,
		Witnesses: []store.Witness{{Name: w.name, Pub: wk.Ed25519, PubMLDSA: wk.MLDSA}}}
	for _, id := range h {
		sp.Identities = append(sp.Identities, store.PlatformIdentity{Gen: id.Gen, Pub: id.Pub, PubMLDSA: id.PubMLDSA})
	}
	enc, err := sp.Encode()
	if err != nil {
		t.Fatal(err)
	}
	d, err := store.DecodePlatformPin(enc)
	if err != nil {
		t.Fatal(err)
	}
	ids, _ := AnchorFromPin(d)
	if len(ids) != 2 || !ids[0].PubMLDSA.Equal(h[0].PubMLDSA) || !ids[1].PubMLDSA.Equal(h[1].PubMLDSA) || CheckIdentities(ids, ids[1]) != nil {
		t.Fatal("anchor of a hybrid pin")
	}
	if anchorHash(ids, nil) != anchorHash(h, nil) {
		t.Fatal("anchor hash of a decoded hybrid pin")
	}
}

// TestIndexUserForm: the audit index records the form of every user;
// read for a pin of the other form, or with the flag set without ML-DSA
// keys, it is refused (ErrConsistency) and rebuilt.
func TestIndexUserForm(t *testing.T) {
	e := newEnv(t, 1, 1)
	e.mustAppend(KindUser, newUser(t).rec(t, 1))
	e.head()
	c, _ := e.client()
	if _, err := c.Refresh(e.now); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(c.opts.IndexFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unmarshalState(data, c.f, c.ids, nil); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	for _, u := range m["users"].(map[string]any) {
		u.(map[string]any)["hybrid"] = true
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unmarshalState(b, c.f, c.ids, nil); !errors.Is(err, ErrConsistency) {
		t.Fatalf("user marked hybrid under an Ed25519 pin: %v", err)
	}
}

// hServerOptions are the options of the server log of a hybrid test
// platform (identity list of the pin, origin, its hybrid witnesses).
func hServerOptions(e *tenv) Options {
	var wv []note.Verifier
	for _, w := range e.ws {
		wv = append(wv, w.verifier)
	}
	return Options{Store: e.st, Identities: e.p.hids(e.t, e.idGen), Revoked: e.rev, Origin: testOrigin, Witnesses: wv, MinWitnesses: e.min}
}

// TestHybridServerLogKeys (logKeysOf, coveringKey): the server log of a
// hybrid pin signs a head only with the hybrid ingest key; the Ed25519
// part of that key signs nothing, and the log key is the hybrid
// verifier (key hash of the hybrid note key).
func TestHybridServerLogKeys(t *testing.T) {
	e := newHybridEnv(t, 1)
	l, err := Open(hServerOptions(e))
	if err != nil {
		t.Fatal(err)
	}
	op := l.(*operatorLog)
	hv, err := NewHybridLogVerifier(e.p.hingest(t, 1).Public())
	if err != nil {
		t.Fatal(err)
	}
	lk, err := op.LogKeys()
	if err != nil || len(lk) != 1 || lk[0].Verifier.KeyHash() != hv.KeyHash() {
		t.Fatalf("log keys of a hybrid pin: %v %v", lk, err)
	}
	ed, err := NewLogSigner(e.p.hingest(t, 1).Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := op.SignHead(ed, e.now); err == nil {
		t.Fatal("head signed by the Ed25519 part of the hybrid ingest key")
	}
	h, err := op.SignHead(e.signer, e.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := note.Open(h.Note, note.VerifierList(hv)); err != nil {
		t.Fatalf("signed head does not open with the hybrid verifier: %v", err)
	}
}

// TestHybridIndexForm (checkStructure): the ML-DSA parts of the index
// are checked against the form of the pin; a certificate or succession
// without or with a shortened pub_mldsa, a user whose idents_mldsa is
// shortened or does not match idents in number, is refused
// (ErrConsistency) and the index rebuilt, never used.
func TestHybridIndexForm(t *testing.T) {
	e := newHybridEnv(t, 1)
	u := newUser(t)
	mbx := newMbx(t)
	e.mustAppend(KindUser, hybridUserRec(t, u, 1))
	e.mustAppend(KindUser, hybridUserRec(t, u, 2))
	succ := e.p.hsucc(t, 2, e.p.hidentity(t, 2).Public(), t0)
	if err := e.st.WritePlatformFile("identity-2.succ", succ); err != nil {
		t.Fatal(err)
	}
	e.mustAppend(KindPlatform, succ)
	e.head()
	c, v := hClient(e)
	if _, err := c.Refresh(e.now); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(c.opts.IndexFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unmarshalState(data, c.f, c.ids, nil); err != nil {
		t.Fatal(err)
	}
	short := func(x any) any {
		s := x.(string)
		return s[:len(s)-8]
	}
	firstOf := func(m map[string]any, k string) map[string]any {
		for _, x := range m[k].(map[string]any) {
			return x.(map[string]any)
		}
		t.Fatalf("index without %s", k)
		return nil
	}
	for name, f := range map[string]func(m map[string]any){
		"certificate without pub_mldsa": func(m map[string]any) { delete(firstOf(m, "certs"), "pub_mldsa") },
		"certificate pub_mldsa short":   func(m map[string]any) { x := firstOf(m, "certs"); x["pub_mldsa"] = short(x["pub_mldsa"]) },
		"succession without pub_mldsa":  func(m map[string]any) { delete(firstOf(m, "succs"), "pub_mldsa") },
		"succession pub_mldsa short":    func(m map[string]any) { x := firstOf(m, "succs"); x["pub_mldsa"] = short(x["pub_mldsa"]) },
		"user without idents_mldsa":     func(m map[string]any) { delete(firstOf(m, "users"), "idents_mldsa") },
		"user idents_mldsa one missing": func(m map[string]any) { x := firstOf(m, "users"); x["idents_mldsa"] = x["idents_mldsa"].([]any)[:1] },
		"user idents_mldsa one too many": func(m map[string]any) {
			x := firstOf(m, "users")
			l := x["idents_mldsa"].([]any)
			x["idents_mldsa"] = append(l, l[0])
		},
		"user idents_mldsa key short": func(m map[string]any) { x := firstOf(m, "users"); l := x["idents_mldsa"].([]any); l[1] = short(l[1]) },
		"user root_mldsa short":       func(m map[string]any) { x := firstOf(m, "users"); x["root_mldsa"] = short(x["root_mldsa"]) },
	} {
		var m map[string]any
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatal(err)
		}
		f(m)
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := unmarshalState(b, c.f, c.ids, nil); !errors.Is(err, ErrConsistency) {
			t.Fatalf("%s: %v", name, err)
		}
		// Used as the index of a client: rebuilt, and an epoch of the
		// user is audited without a panic.
		if err := os.WriteFile(c.opts.IndexFile, b, 0o600); err != nil {
			t.Fatal(err)
		}
		nv := hVerifier(e, e.p.hids(t, 1))
		nv.Last = v.Last
		l, err := Open(Options{Store: e.st, Verifier: nv, IndexFile: c.opts.IndexFile})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := l.Lookup(KindUser, u.id[:]); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		again, err := os.ReadFile(c.opts.IndexFile)
		if err != nil || !bytes.Equal(again, data) {
			t.Fatalf("%s: index not rebuilt", name)
		}
	}
	e.mustAppend(KindEpoch, mkEpoch2(t, mbx, 1, nil, u, 2, []store.Member{member(u, 2)}, t0))
}

// TestHybridRevokedCertsForm (revokedCerts): under a hybrid pin an
// Ed25519 ingest certificate of a revoked generation is an invalid entry
// of class "revoked" (the revocation is checked before the form); it
// yields no verifier, so a head signed by its key is no ErrRevokedHead
// but an unopenable head (ErrConsistency). A hybrid certificate of the
// revoked generation does yield the hybrid verifier.
func TestHybridRevokedCertsForm(t *testing.T) {
	for _, hybrid := range []bool{false, true} {
		e := newHybridEnv(t, 1)
		e.rev = []Revoked{{Role: store.KeyRoleIngest, Gen: 2, AtSize: 1, AtTime: t0}}
		e.op = hOpenOp(e)
		var b []byte
		var signer note.Signer
		if hybrid {
			b = e.p.hcert(t, keys.RoleIngest, 2, 1, t0)
			signer = hLogSigner(e, 2)
		} else {
			c, err := keys.NewPlatformCert(e.p.hidentity(t, 1).Ed25519, 1, keys.RoleIngest, 2, e.p.ingest(t, 2).Public().(ed25519.PublicKey), t0)
			if err != nil {
				t.Fatal(err)
			}
			b, _ = c.Encode()
			signer = e.logSigner(2)
		}
		if _, err := e.op.Append(KindPlatform, b); !errors.Is(err, ErrRevoked) {
			t.Fatalf("hybrid=%v: append of the revoked certificate: %v", hybrid, err)
		}
		idx := writeRaw(t, e, KindPlatform, b)
		e.op = hOpenOp(e)
		class := ""
		for _, x := range e.op.(*operatorLog).Invalid() {
			if x.Index == idx {
				class = x.Class
			}
		}
		if class != "revoked" {
			t.Fatalf("hybrid=%v: class %q, want revoked", hybrid, class)
		}
		e.publish(e.headOf(e.now.UnixMilli()), signer, e.ws[0].signer)
		l, err := Open(hServerOptions(e))
		if err != nil {
			t.Fatal(err)
		}
		_, err = l.(*operatorLog).SignHead(e.signer, e.now)
		if hybrid {
			if !errors.Is(err, ErrRevokedHead) {
				t.Fatalf("hybrid revoked certificate: %v", err)
			}
		} else if errors.Is(err, ErrRevokedHead) || !errors.Is(err, ErrConsistency) {
			t.Fatalf("Ed25519 revoked certificate under a hybrid pin gave a verifier: %v", err)
		}
	}
}
