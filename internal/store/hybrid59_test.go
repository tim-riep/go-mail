package store

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tim-riep/go-mail/internal/envelope"
	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/rec"
)

// Tests of task 59 (P3): the records of store in the hybrid form of
// version 1.5 (PLAN 2.2, 2.4, 3.5, 3.7, 3.8; PQ-ENTWURF 2.7).

// hybridUser is a hybrid test user: user.rec with field 5, hybrid
// generations 1..n, and the keys of the current generation.
type hybridUser struct {
	user         *User
	root         *keys.HybridPrivateKey
	identity     *keys.HybridPrivateKey
	unwrap       *ecdh.PrivateKey
	unwrapHybrid hpke.PrivateKey
}

// hybridGen returns the hybrid generation certificate gen of d, signed
// by root.
func hybridGen(t testing.TB, d *keys.UserRoot, root *keys.HybridPrivateKey, gen uint32) (*keys.GenerationCert, *keys.HybridPrivateKey, *ecdh.PrivateKey, hpke.PrivateKey) {
	t.Helper()
	id, err := d.HybridIdentityKey(gen)
	if err != nil {
		t.Fatal(err)
	}
	uw, err := d.UnwrapKey(gen)
	if err != nil {
		t.Fatal(err)
	}
	uh, err := d.UnwrapKeyHybrid(gen)
	if err != nil {
		t.Fatal(err)
	}
	c, err := keys.NewHybridGenerationCert(root, gen, id.Public(), uw.PublicKey(), uh.PublicKey(), int64(gen))
	if err != nil {
		t.Fatal(err)
	}
	return c, id, uw, uh
}

func newHybridUser(t testing.TB, b byte, gens int) *hybridUser {
	t.Helper()
	seed := keys.Seed{b, 0x59}
	d := keys.DeriveUser(&seed)
	defer d.Zero()
	root, err := d.HybridRootKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := root.Public()
	hu := &hybridUser{root: root, user: &User{ID: ID{b, 2}, RootPub: pub.Ed25519, RootMLDSAPub: pub.MLDSA}}
	for g := uint32(1); g <= uint32(gens); g++ {
		c, id, uw, uh := hybridGen(t, d, root, g)
		hu.user.Generations = append(hu.user.Generations, c)
		hu.identity, hu.unwrap, hu.unwrapHybrid = id, uw, uh
	}
	if gens <= MaxHybridGenerations {
		if err := hu.user.SignHybrid(root); err != nil {
			t.Fatal(err)
		}
	}
	return hu
}

// signer returns the identity of the current generation of hu in its
// form.
func (hu *hybridUser) signer() keys.SignerKey { return hu.user.Current().Identity() }

func hybridKEM(t testing.TB, b byte) hpke.PrivateKey {
	t.Helper()
	k, err := hpke.MLKEM768X25519().NewPrivateKey(bytes.Repeat([]byte{b}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// unsignedEpoch2 returns epoch n of suite 2 with hu as its only member
// and signer.
func unsignedEpoch2(t testing.TB, hu *hybridUser, mbx ID, n uint32, begin int64, reason Reason, prev []byte) *Epoch {
	t.Helper()
	e := &Epoch{
		MailboxID: mbx, Number: n, Begin: begin, Reason: reason, Suite: envelope.Suite2,
		ContentHybridPub: hybridKEM(t, byte(n)).PublicKey(), MetaHybridPub: hybridKEM(t, byte(n)+100).PublicKey(),
		Members:  []Member{{Kind: MemberUser, ID: hu.user.ID, Gen: hu.user.Current().Gen}},
		SignerID: hu.user.ID, SignerGen: hu.user.Current().Gen,
	}
	if prev != nil {
		e.PrevHash = EpochHash(prev)
	}
	return e
}

func signEpoch2(t testing.TB, hu *hybridUser, e *Epoch) (*Epoch, []byte) {
	t.Helper()
	if err := e.SignHybrid(hu.identity); err != nil {
		t.Fatal(err)
	}
	data, err := e.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return e, data
}

// rawEpoch encodes the fields of an epoch without any check of Encode,
// with the given suite byte, keys and signature.
func rawEpoch(e *Epoch, suite uint8, content, meta, sig []byte) []byte {
	members := []*rec.Record{rec.New(MemberSchema).SetU8(1, 1).SetBytes(2, e.SignerID[:]).SetU32(3, e.SignerGen)}
	r := rec.New(EpochSchema).SetBytes(1, e.MailboxID[:]).SetU32(2, e.Number).SetI64(3, e.Begin).
		SetU8(4, uint8(e.Reason)).SetU8(5, suite).SetBytes(6, content).SetBytes(7, meta).SetList(8, members)
	if e.Number > 1 {
		r.SetBytes(10, e.PrevHash[:])
	}
	b, err := r.SetBytes(11, e.SignerID[:]).SetU32(12, e.SignerGen).SetBytes(13, sig).Encode()
	if err != nil {
		return nil // beyond the bounds of the schema
	}
	return b
}

// TestEpochSuite2: an epoch of suite 2 is signed, encoded and decoded
// byte-identically with keys of 1216 bytes and a hybrid signature; the
// fields of suite 1 stay nil.
func TestEpochSuite2(t *testing.T) {
	hu := newHybridUser(t, 1, 1)
	mbx := ID{9}
	_, d1 := signEpoch2(t, hu, unsignedEpoch2(t, hu, mbx, 1, 100, ReasonRegular, nil))
	e2 := unsignedEpoch2(t, hu, mbx, 2, 200, ReasonMemberAdded, d1)
	other := newHybridUser(t, 2, 1)
	e2.Members = append(e2.Members, Member{MemberUser, other.user.ID, 1})
	e2, d2 := signEpoch2(t, hu, e2)
	for _, d := range [][]byte{d1, d2} {
		got, err := DecodeEpoch(d)
		if err != nil {
			t.Fatal(err)
		}
		if again, err := got.Encode(); err != nil || !bytes.Equal(again, d) {
			t.Fatal("epoch of suite 2 not byte-identical")
		}
		if got.Suite != envelope.Suite2 || got.ContentPub != nil || got.MetaPub != nil ||
			len(got.ContentHybridPub.Bytes()) != 1216 || len(got.MetaHybridPub.Bytes()) != 1216 || len(got.Signature) != 3373 {
			t.Fatal("fields of suite 2")
		}
		if err := got.VerifySignatureBy(hu.signer()); err != nil {
			t.Fatal(err)
		}
	}
	// PQ-ENTWURF 2.7: 6105 bytes with two members.
	if len(d2) != 6105 {
		t.Fatalf("epoch of suite 2 with two members: %d bytes", len(d2))
	}
	// Signing in the other form is refused before anything is signed.
	e := unsignedEpoch2(t, hu, mbx, 1, 100, ReasonRegular, nil)
	if err := e.Sign(hu.identity.Ed25519); !errors.Is(err, keys.ErrForm) || e.Signature != nil {
		t.Fatalf("Ed25519 signature on suite 2: %v", err)
	}
	tu := newTestUser(t, 3, 1)
	e1 := unsignedEpoch(t, tu, mbx, 1, 100, ReasonRegular, nil)
	if err := e1.SignHybrid(hu.identity); !errors.Is(err, keys.ErrForm) || e1.Signature != nil {
		t.Fatalf("hybrid signature on suite 1: %v", err)
	}
	// Encode requires the length of the form of the suite.
	e2c := *e2
	e2c.Signature = e2.Signature[:64]
	if _, err := e2c.Encode(); !errors.Is(err, ErrRecord) {
		t.Fatal("suite 2 encoded with 64-byte signature")
	}
	// Keys of the other suite in an epoch, or of both.
	for name, f := range map[string]func(e *Epoch){
		"suite 2 with X25519 content": func(e *Epoch) { e.ContentPub = x25519(t, 1).PublicKey() },
		"suite 2 without meta":        func(e *Epoch) { e.MetaHybridPub = nil },
		"suite 2 with DHKEM key":      func(e *Epoch) { k, _ := hpke.NewDHKEMPublicKey(x25519(t, 2).PublicKey()); e.MetaHybridPub = k },
		"suite 1 with hybrid content": func(e *Epoch) {
			e.Suite = envelope.Suite1
			e.ContentPub, e.MetaPub = x25519(t, 1).PublicKey(), x25519(t, 2).PublicKey()
		},
		"suite 3 with hybrid keys":     func(e *Epoch) { e.Suite = 3 },
		"suite 1 with X25519 and none": func(e *Epoch) { e.Suite = envelope.Suite1; e.ContentHybridPub, e.MetaHybridPub = nil, nil },
	} {
		c := *e2
		f(&c)
		if name == "suite 1 with X25519 and none" {
			// The valid suite 1 form: only the signature is of the
			// wrong form now.
			c.ContentPub, c.MetaPub = x25519(t, 1).PublicKey(), x25519(t, 2).PublicKey()
			if _, err := c.Encode(); !errors.Is(err, ErrRecord) {
				t.Fatalf("%s: hybrid signature encoded in suite 1: %v", name, err)
			}
			continue
		}
		if _, err := c.Encode(); !errors.Is(err, ErrRecord) {
			t.Fatalf("%s accepted by Encode: %v", name, err)
		}
		if err := c.SignHybrid(hu.identity); !errors.Is(err, ErrRecord) {
			t.Fatalf("%s accepted by SignHybrid: %v", name, err)
		}
	}
}

// TestEpochLengthsBySuite: the lengths of fields 6, 7 and 13 follow
// from field 5 (3.8, 3.5 rule 7), never the other way round. A record
// whose lengths are those of the other suite, or of none, is rejected,
// also when only field 5 is changed.
func TestEpochLengthsBySuite(t *testing.T) {
	hu := newHybridUser(t, 1, 1)
	tu := newTestUser(t, 2, 1)
	mbx := ID{9}
	e2, d2 := signEpoch2(t, hu, unsignedEpoch2(t, hu, mbx, 1, 100, ReasonRegular, nil))
	e1, d1 := newTestEpoch(t, tu, mbx, 1, 100, nil)
	c2, m2, s2 := e2.ContentHybridPub.Bytes(), e2.MetaHybridPub.Bytes(), e2.Signature
	c1, m1, s1 := e1.ContentPub.Bytes(), e1.MetaPub.Bytes(), e1.Signature
	if !bytes.Equal(rawEpoch(e2, 2, c2, m2, s2), d2) || !bytes.Equal(rawEpoch(e1, 1, c1, m1, s1), d1) {
		t.Fatal("rawEpoch does not rebuild the valid encodings")
	}
	junk := bytes.Repeat([]byte{0xff}, 1216)
	cases := map[string][]byte{
		"suite 2 relabelled as 1":     rawEpoch(e2, 1, c2, m2, s2),
		"suite 1 relabelled as 2":     rawEpoch(e1, 2, c1, m1, s1),
		"suite 3 with hybrid fields":  rawEpoch(e2, 3, c2, m2, s2),
		"suite 3 with X25519 fields":  rawEpoch(e1, 3, c1, m1, s1),
		"suite 0":                     rawEpoch(e1, 0, c1, m1, s1),
		"suite 1 with 3373-byte sig":  rawEpoch(e1, 1, c1, m1, append(append([]byte(nil), s1...), make([]byte, 3309)...)),
		"suite 2 sig 3372":            rawEpoch(e2, 2, c2, m2, s2[:3372]),
		"suite 1 sig 65":              rawEpoch(e1, 1, c1, m1, append(append([]byte(nil), s1...), 0)),
		"suite 2 with X25519 content": rawEpoch(e2, 2, c1, m2, s2),
		"suite 2 with X25519 meta":    rawEpoch(e2, 2, c2, m1, s2),
		"suite 1 with hybrid content": rawEpoch(e1, 1, c2, m1, s1),
		"suite 2 content 1215":        rawEpoch(e2, 2, c2[:1215], m2, s2),
		"suite 2 content not a key":   rawEpoch(e2, 2, junk, m2, s2),
		"suite 1 content 33":          rawEpoch(e1, 1, append(append([]byte(nil), c1...), 0), m1, s1),
		"suite 2 meta empty":          rawEpoch(e2, 2, c2, nil, s2),
		"suite 2 Ed25519 part of sig": rawEpoch(e2, 2, c2, m2, s2[:64]),
		"suite 2 ML-DSA part of sig":  rawEpoch(e2, 2, c2, m2, s2[64:]),
		"suite 1 sig of zeros, 3373":  rawEpoch(e1, 1, c1, m1, make([]byte, 3373)),
	}
	for name, data := range cases {
		if data == nil {
			t.Fatalf("%s: not encodable", name)
		}
		if _, err := DecodeEpoch(data); err == nil {
			t.Fatalf("%s accepted", name)
		} else if !errors.Is(err, ErrRecord) && !strings.Contains(err.Error(), "rec:") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// The lengths are checked right after decoding, before any key is
	// parsed (3.8): the error names the lengths of the suite, not a
	// failed key. (Without this check the key parsers would still reject
	// every wrong length; the text pins the order.)
	for _, name := range []string{"suite 2 relabelled as 1", "suite 1 relabelled as 2", "suite 2 content 1215", "suite 2 with X25519 meta"} {
		if _, err := DecodeEpoch(cases[name]); err == nil || !strings.Contains(err.Error(), "public keys of suite") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// Above the bound of the schema (rec refuses to encode it; the
	// decoder applies the same schema).
	if rawEpoch(e2, 2, append(append([]byte(nil), c2...), 0), m2, s2) != nil ||
		rawEpoch(e2, 2, c2, m2, append(append([]byte(nil), s2...), 0)) != nil {
		t.Fatal("schema allows more than 1216/3373 bytes")
	}
}

// TestEpochVerifySignatureRejectsSuite2 (Rev-57-1 N4, PLAN 17
// "Umsetzung", Vorgabe 5): the Ed25519 check of an epoch rejects every
// epoch of suite 2, even with the Ed25519 key of its hybrid signer and a
// hybrid signature whose Ed25519 part is valid; the new check binds the
// suite to the form of the signer before any signature is checked.
func TestEpochVerifySignatureRejectsSuite2(t *testing.T) {
	hu := newHybridUser(t, 1, 1)
	tu := newTestUser(t, 2, 1)
	mbx := ID{9}
	e2, _ := signEpoch2(t, hu, unsignedEpoch2(t, hu, mbx, 1, 100, ReasonRegular, nil))
	e1, _ := newTestEpoch(t, tu, mbx, 1, 100, nil)
	edOnly := keys.SignerKey{Ed25519: hu.signer().Ed25519}
	if err := e2.VerifySignature(hu.signer().Ed25519); !errors.Is(err, keys.ErrForm) {
		t.Fatalf("VerifySignature on suite 2: %v", err)
	}
	// Even an epoch of suite 2 that carries a valid Ed25519 signature of
	// the old form under the Ed25519 part of the hybrid key.
	tbs, _ := e2.record(false).Encode()
	old, _ := keys.Sign(hu.identity.Ed25519, keys.DomainEpoch, tbs)
	e2old := *e2
	e2old.Signature = old
	if err := e2old.VerifySignature(hu.signer().Ed25519); !errors.Is(err, keys.ErrForm) {
		t.Fatalf("VerifySignature on suite 2 with an old signature: %v", err)
	}
	for name, c := range map[string]struct {
		e      *Epoch
		signer keys.SignerKey
	}{
		"suite 2, Ed25519 signer":                {e2, edOnly},
		"suite 2 with old signature, Ed signer":  {&e2old, edOnly},
		"suite 2 with old signature, hybrid":     {&e2old, hu.signer()},
		"suite 1, hybrid signer":                 {e1, tu.signerAsHybrid(t)},
		"suite 1, hybrid signer of another user": {e1, hu.signer()},
	} {
		if err := c.e.VerifySignatureBy(c.signer); !errors.Is(err, keys.ErrForm) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := e2.VerifySignatureBy(hu.signer()); err != nil {
		t.Fatal(err)
	}
	if err := e1.VerifySignatureBy(keys.SignerKey{Ed25519: tu.identity.Public().(ed25519.PublicKey)}); err != nil {
		t.Fatal(err)
	}
	if err := e1.VerifySignature(tu.identity.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	// Each part of the hybrid signature counts.
	for i, pos := range []int{0, 63, 64, 3372} {
		c := *e2
		c.Signature = bytes.Clone(e2.Signature)
		c.Signature[pos] ^= 1
		if err := c.VerifySignatureBy(hu.signer()); !errors.Is(err, keys.ErrSignature) {
			t.Fatalf("flip %d: %v", i, err)
		}
	}
	// Another hybrid signer, or parts swapped.
	if err := e2.VerifySignatureBy(newHybridUser(t, 3, 1).signer()); !errors.Is(err, keys.ErrSignature) {
		t.Fatal("other signer")
	}
	sw := *e2
	sw.Signature = append(bytes.Clone(e2.Signature[64:]), e2.Signature[:64]...)
	if err := sw.VerifySignatureBy(hu.signer()); !errors.Is(err, keys.ErrSignature) {
		t.Fatal("swapped parts")
	}
	// Unknown suites.
	bad := *e1
	bad.Suite = 3
	// VerifySignature checks only suite 1 (the Ed25519 form): every
	// other suite is the other form to it, refused before any signature.
	if err := bad.VerifySignature(tu.identity.Public().(ed25519.PublicKey)); !errors.Is(err, keys.ErrForm) || errors.Is(err, keys.ErrSignature) {
		t.Fatalf("suite 3 by VerifySignature: %v, want keys.ErrForm before any signature", err)
	}
	if err := bad.VerifySignatureBy(keys.SignerKey{Ed25519: tu.identity.Public().(ed25519.PublicKey)}); !errors.Is(err, ErrRecord) || errors.Is(err, keys.ErrSignature) {
		t.Fatalf("suite 3 by VerifySignatureBy: %v, want ErrRecord before any signature", err)
	}
}

// signerAsHybrid returns a hybrid key whose Ed25519 part is the identity
// of tu: a hybrid signer that an epoch of suite 1 must refuse.
func (tu *testUser) signerAsHybrid(t testing.TB) keys.SignerKey {
	t.Helper()
	ml := newHybridUser(t, 0x77, 1).signer().MLDSA
	return keys.SignerKey{Ed25519: tu.identity.Public().(ed25519.PublicKey), MLDSA: ml}
}

// TestEpochKeysSuite2: the epoch keys of suite 2 are the seeds of the
// hybrid KEM in the same record (166 bytes). DecodeEpochKeys reads them
// in the suite of the epoch; Matches binds that reading (3.8). Encoding
// twice gives the same bytes and leaves the keys usable (PQ-ENTWURF 2.3,
// mandatory test).
func TestEpochKeysSuite2(t *testing.T) {
	hu := newHybridUser(t, 1, 1)
	tu := newTestUser(t, 2, 1)
	mbx := ID{9}
	e := unsignedEpoch2(t, hu, mbx, 1, 1, ReasonRegular, nil)
	e.ContentHybridPub, e.MetaHybridPub = hybridKEM(t, 1).PublicKey(), hybridKEM(t, 101).PublicKey()
	e, _ = signEpoch2(t, hu, e)
	e1, _ := newTestEpoch(t, tu, mbx, 1, 1, nil)
	k := &EpochKeys{MailboxID: mbx, Epoch: 1, ContentHybrid: hybridKEM(t, 1), MetaHybrid: hybridKEM(t, 101), Index: [32]byte{7}}

	// Mandatory test: encode the same object twice.
	a, err := k.Encode()
	if err != nil {
		t.Fatal(err)
	}
	b, err := k.Encode()
	if err != nil || !bytes.Equal(a, b) {
		t.Fatal("second encoding differs")
	}
	if seed, err := k.ContentHybrid.Bytes(); err != nil || !bytes.Equal(seed, bytes.Repeat([]byte{1}, 32)) {
		t.Fatal("seed of the content key overwritten by Encode")
	}
	if seed, err := k.MetaHybrid.Bytes(); err != nil || !bytes.Equal(seed, bytes.Repeat([]byte{101}, 32)) {
		t.Fatal("seed of the meta key overwritten by Encode")
	}
	if !k.Matches(e) {
		t.Fatal("keys no longer match their public keys after encoding")
	}
	if len(a) != 166 {
		t.Fatalf("epoch-keys of suite 2: %d bytes", len(a))
	}
	// The caller wipes the result; the keys stay intact.
	keys.Wipe(a)
	if c, err := k.Encode(); err != nil || !bytes.Equal(c, b) {
		t.Fatal("encoding after wiping the earlier result")
	}

	d, err := DecodeEpochKeys(b, envelope.Suite2)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Matches(e) || d.Content != nil || d.Meta != nil || d.Index != k.Index {
		t.Fatal("decoded keys of suite 2")
	}
	if again, err := d.Encode(); err != nil || !bytes.Equal(again, b) {
		t.Fatal("round trip of suite 2")
	}
	// The same bytes read in suite 1 are X25519 keys: they never match
	// the epoch of suite 2, and keys of suite 2 never match an epoch of
	// suite 1.
	d1, err := DecodeEpochKeys(b, envelope.Suite1)
	if err != nil {
		t.Fatal(err)
	}
	if d1.Matches(e) {
		t.Fatal("keys read in suite 1 match an epoch of suite 2")
	}
	k1 := &EpochKeys{MailboxID: mbx, Epoch: 1, Content: x25519(t, byte(1)), Meta: x25519(t, byte(101)), Index: [32]byte{7}}
	if !k1.Matches(e1) {
		t.Fatal("suite 1 keys")
	}
	b1, _ := k1.Encode()
	dd, err := DecodeEpochKeys(b1, envelope.Suite2)
	if err != nil {
		t.Fatal(err)
	}
	if dd.Matches(e1) || d.Matches(e1) {
		t.Fatal("keys of suite 2 match an epoch of suite 1")
	}
	// Other key, other epoch, other mailbox.
	for name, f := range map[string]func(k *EpochKeys){
		"other meta":    func(k *EpochKeys) { k.MetaHybrid = hybridKEM(t, 5) },
		"other content": func(k *EpochKeys) { k.ContentHybrid = hybridKEM(t, 5) },
		"swapped":       func(k *EpochKeys) { k.ContentHybrid, k.MetaHybrid = k.MetaHybrid, k.ContentHybrid },
		"other epoch":   func(k *EpochKeys) { k.Epoch = 2 },
		"other mailbox": func(k *EpochKeys) { k.MailboxID = ID{8} },
		"both forms":    func(k *EpochKeys) { k.Content = x25519(t, 1) },
	} {
		c := *d
		f(&c)
		if c.Matches(e) {
			t.Fatalf("%s matched", name)
		}
	}
	if d.Matches(nil) {
		t.Fatal("nil epoch")
	}
	// Incomplete or mixed keys are not encoded.
	dh, _ := hpke.NewDHKEMPrivateKey(x25519(t, 3))
	for name, bad := range map[string]*EpochKeys{
		"only content":      {MailboxID: mbx, Epoch: 1, ContentHybrid: hybridKEM(t, 1)},
		"mixed":             {MailboxID: mbx, Epoch: 1, Content: x25519(t, 1), MetaHybrid: hybridKEM(t, 1)},
		"both forms":        {MailboxID: mbx, Epoch: 1, Content: x25519(t, 1), Meta: x25519(t, 2), ContentHybrid: hybridKEM(t, 1), MetaHybrid: hybridKEM(t, 2)},
		"DHKEM key":         {MailboxID: mbx, Epoch: 1, ContentHybrid: dh, MetaHybrid: hybridKEM(t, 1)},
		"zero mailbox":      {Epoch: 1, ContentHybrid: hybridKEM(t, 1), MetaHybrid: hybridKEM(t, 2)},
		"no keys":           {MailboxID: mbx, Epoch: 1},
		"zero epoch number": {MailboxID: mbx, ContentHybrid: hybridKEM(t, 1), MetaHybrid: hybridKEM(t, 2)},
	} {
		if _, err := bad.Encode(); !errors.Is(err, ErrRecord) {
			t.Fatalf("%s encoded: %v", name, err)
		}
	}
	// Unknown suites are not read.
	for _, s := range []envelope.Suite{0, 3, 255} {
		if _, err := DecodeEpochKeys(b, s); !errors.Is(err, ErrRecord) {
			t.Fatalf("suite %d: %v", s, err)
		}
	}
	d.Zero()
	if d.ContentHybrid != nil || d.MetaHybrid != nil || d.Index != [32]byte{} {
		t.Fatal("Zero")
	}
}

// TestEpochFilesSuite2: content.pub and meta.pub hold fields 6 and 7 in
// the length of the suite (section 4, 3.8).
func TestEpochFilesSuite2(t *testing.T) {
	s, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	hu := newHybridUser(t, 1, 1)
	tu := newTestUser(t, 2, 1)
	e2, d2 := signEpoch2(t, hu, unsignedEpoch2(t, hu, ID{9}, 1, 1, ReasonRegular, nil))
	e1, _ := newTestEpoch(t, tu, ID{8}, 1, 1, nil)
	for _, e := range []*Epoch{e2, e1} {
		if _, err := s.WriteEpoch(e); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		e             *Epoch
		content, meta []byte
	}{{e2, e2.ContentHybridPub.Bytes(), e2.MetaHybridPub.Bytes()}, {e1, e1.ContentPub.Bytes(), e1.MetaPub.Bytes()}} {
		dir := s.EpochDir(c.e.MailboxID, 1)
		cb, err1 := os.ReadFile(filepath.Join(dir, "content.pub"))
		mb, err2 := os.ReadFile(filepath.Join(dir, "meta.pub"))
		if err1 != nil || err2 != nil || !bytes.Equal(cb, c.content) || !bytes.Equal(mb, c.meta) {
			t.Fatalf("public key files of suite %d", c.e.Suite)
		}
		if want := epochKeySize(c.e.Suite); len(cb) != want || len(mb) != want {
			t.Fatalf("length of the public key files of suite %d", c.e.Suite)
		}
	}
	got, data, err := s.ReadEpoch(ID{9}, 1)
	if err != nil || !bytes.Equal(data, d2) || got.Suite != envelope.Suite2 {
		t.Fatal(err)
	}
	if _, err := s.EnsureEpoch(e2); err != nil {
		t.Fatal(err)
	}
	// An epoch without the keys of its suite writes nothing.
	bad := *e2
	bad.ContentHybridPub = nil
	if err := s.writeEpochKeys(&bad); !errors.Is(err, ErrRecord) {
		t.Fatal(err)
	}
}

// TestChainSuiteBackwards: suites never go backwards along the chain
// (3.5 rule 3), also across discarded epochs: the predecessor is the
// epoch with the next lower number, discarded or discarded by the new
// epoch. S1 -> S2 -> S1 is rejected; S1 -> S2 -> S2 is accepted.
func TestChainSuiteBackwards(t *testing.T) {
	a := newTestUser(t, 1, 1)
	h := newHybridUser(t, 2, 1)
	mbx := ID{9}
	members := []Member{{MemberUser, a.user.ID, 1}, {MemberUser, h.user.ID, 1}}
	type step struct {
		suite    envelope.Suite
		begin    int64
		reason   Reason
		discards []uint32
	}
	build := func(t *testing.T, steps []step) ([]*Epoch, [][]byte) {
		var es []*Epoch
		var ds [][]byte
		var prev []byte
		for i, s := range steps {
			n := uint32(i + 1)
			reason := s.reason
			if reason == 0 {
				reason = ReasonRegular
			}
			var e *Epoch
			var d []byte
			if s.suite == envelope.Suite2 {
				e = unsignedEpoch2(t, h, mbx, n, s.begin, reason, prev)
				e.Members = members
				e.Discards = s.discards
				e, d = signEpoch2(t, h, e)
			} else {
				e = unsignedEpoch(t, a, mbx, n, s.begin, reason, prev)
				e.Members = members
				e.Discards = s.discards
				e, d = signEpoch(t, a, e)
			}
			es, ds = append(es, e), append(ds, d)
			prev = d
		}
		return es, ds
	}
	s1, s2 := envelope.Suite1, envelope.Suite2
	cases := []struct {
		name  string
		steps []step
		fail  int
	}{
		{"S1 S2 S2", []step{{s1, 100, 0, nil}, {s2, 200, 0, nil}, {s2, 300, 0, nil}}, -1},
		{"S2 S2", []step{{s2, 100, 0, nil}, {s2, 200, 0, nil}}, -1},
		{"S1 S2 S1", []step{{s1, 100, 0, nil}, {s2, 200, 0, nil}, {s1, 300, 0, nil}}, 2},
		{"S2 S1", []step{{s2, 100, 0, nil}, {s1, 200, 0, nil}}, 1},
		// The new epoch discards its predecessor of suite 2: still its
		// predecessor.
		{"S1 S2, S1 discarding the S2", []step{{s1, 100, 0, nil}, {s2, 300, 0, nil}, {s1, 150, ReasonMemberRemoved, []uint32{2}}}, 2},
		// An epoch of suite 2 discarded earlier: the next epoch after it
		// has suite 2, so suite 1 stays impossible.
		{"S1 S2 discarded by S2, then S1", []step{{s1, 100, 0, nil}, {s2, 300, 0, nil}, {s2, 150, ReasonMemberRemoved, []uint32{2}}, {s1, 200, 0, nil}}, 3},
		{"S1 S2 discarded by S2, then S2", []step{{s1, 100, 0, nil}, {s2, 300, 0, nil}, {s2, 150, ReasonMemberRemoved, []uint32{2}}, {s2, 200, 0, nil}}, -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			es, ds := build(t, tc.steps)
			ch := NewChain()
			for i := range es {
				head := ch.Head()
				err := ch.Add(es[i], ds[i])
				if i == tc.fail {
					if !errors.Is(err, ErrChain) || !strings.Contains(err.Error(), "suite 1 after suite 2") {
						t.Fatalf("step %d: %v", i, err)
					}
					if ch.Head() != head {
						t.Fatal("a rejected epoch changed the chain")
					}
					return
				}
				if err != nil {
					t.Fatalf("step %d: %v", i, err)
				}
			}
			if tc.fail >= 0 {
				t.Fatal("no step rejected")
			}
		})
	}
}

// encodeUserRaw encodes u with signature sig, without the checks of
// Encode.
func encodeUserRaw(t testing.TB, u *User, sig []byte) []byte {
	t.Helper()
	c := *u
	c.Signature = sig
	r, err := c.record(true)
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// signUserRaw signs the record of u with root in hybrid form (or with
// the Ed25519 part if ed), without any check, and encodes it.
func signUserRaw(t testing.TB, u *User, root *keys.HybridPrivateKey, ed bool) []byte {
	t.Helper()
	tbs, err := u.tbs()
	if err != nil {
		t.Fatal(err)
	}
	var sig []byte
	if ed {
		sig, err = keys.Sign(root.Ed25519, keys.DomainUser, tbs)
	} else {
		sig, err = keys.SignHybrid(root, keys.DomainUser, tbs)
	}
	if err != nil {
		t.Fatal(err)
	}
	return encodeUserRaw(t, u, sig)
}

// TestUserHybrid: user.rec with field 5 is decoded and verified in the
// hybrid form (Rev-50e-1 H1): DecodeUser, Encode and check branch on
// field 5. Every generation has the form of the record; a generation of
// the other form makes the whole record invalid (2.2, 3.8).
func TestUserHybrid(t *testing.T) {
	hu := newHybridUser(t, 1, 3)
	data, err := hu.user.Encode()
	if err != nil {
		t.Fatal(err)
	}
	u, err := DecodeUser(data)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := u.Encode(); err != nil || !bytes.Equal(again, data) {
		t.Fatal("hybrid user.rec not byte-identical")
	}
	if !u.IsHybrid() || !u.RootMLDSAPub.Equal(hu.user.RootMLDSAPub) || len(u.Signature) != keys.HybridSignatureSize || !u.RootKey().IsHybrid() {
		t.Fatal("fields of a hybrid user")
	}
	for _, g := range u.Generations {
		if !g.IsHybrid() {
			t.Fatal("generation not hybrid")
		}
	}
	if err := u.VerifyHybrid(); err != nil {
		t.Fatal(err)
	}
	// PQ-ENTWURF 2.7: 5412 + 6688 n bytes.
	if len(data) != 5412+6688*3 {
		t.Fatalf("hybrid user.rec with 3 generations: %d bytes", len(data))
	}
	// The forms do not mix in signing.
	tu := newTestUser(t, 2, 1)
	if err := hu.user.Sign(hu.root.Ed25519); !errors.Is(err, keys.ErrForm) {
		t.Fatalf("Ed25519 signature on a hybrid user: %v", err)
	}
	if err := tu.user.SignHybrid(hu.root); !errors.Is(err, keys.ErrForm) {
		t.Fatalf("hybrid signature on a user without field 5: %v", err)
	}
	if err := tu.user.VerifyHybrid(); !errors.Is(err, keys.ErrForm) {
		t.Fatalf("VerifyHybrid on a user without field 5: %v", err)
	}
	if !tu.user.RootKey().Ed25519.Equal(tu.user.RootPub) || tu.user.RootKey().IsHybrid() || tu.user.IsHybrid() {
		t.Fatal("RootKey of a user without field 5")
	}
	other := newHybridUser(t, 3, 2)
	c := *hu.user
	if err := c.SignHybrid(other.root); !errors.Is(err, ErrRecord) {
		t.Fatalf("signed with another root: %v", err)
	}
	if err := c.SignHybrid(&keys.HybridPrivateKey{Ed25519: hu.root.Ed25519, MLDSA: other.root.MLDSA}); !errors.Is(err, ErrRecord) {
		t.Fatalf("signed with another ML-DSA root: %v", err)
	}
	if err := c.SignHybrid(nil); !errors.Is(err, ErrRecord) {
		t.Fatalf("signed with no root: %v", err)
	}
	// Encode requires the length of the form of field 5.
	c.Signature = hu.user.Signature[:64]
	if _, err := c.Encode(); !errors.Is(err, ErrRecord) {
		t.Fatal("hybrid user.rec encoded with a 64-byte signature")
	}

	seed := keys.Seed{1, 0x59}
	d := keys.DeriveUser(&seed)
	defer d.Zero()
	tseed := keys.Seed{2}
	td := keys.DeriveUser(&tseed)
	defer td.Zero()
	edGen := func(root ed25519.PrivateKey, dd *keys.UserRoot, g uint32) *keys.GenerationCert {
		id, _ := dd.IdentityKey(g)
		uw, _ := dd.UnwrapKey(g)
		cert, err := keys.NewGenerationCert(root, g, id.Public().(ed25519.PublicKey), uw.PublicKey(), int64(g))
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	troot, _ := td.RootKey()
	// A hybrid root of the Ed25519 user, for a hybrid generation in its
	// record.
	thybrid := &keys.HybridPrivateKey{Ed25519: troot, MLDSA: hu.root.MLDSA}
	hgen2, _, _, _ := hybridGen(t, td, thybrid, 2)

	withGens := func(u *User, gens ...*keys.GenerationCert) *User {
		c := *u
		c.Generations = gens
		return &c
	}
	g := hu.user.Generations
	mlOther := other.user.RootMLDSAPub
	cases := map[string][]byte{
		// A hybrid user with one Ed25519 generation, signed by the
		// Ed25519 part of its root.
		"hybrid user, Ed25519 generation 2": signUserRaw(t, withGens(hu.user, g[0], edGen(hu.root.Ed25519, d, 2)), hu.root, false),
		"hybrid user, Ed25519 generation 1": signUserRaw(t, withGens(hu.user, edGen(hu.root.Ed25519, d, 1)), hu.root, false),
		// A user without field 5 with one hybrid generation.
		"Ed25519 user, hybrid generation 2": encodeUserRaw(t, withGens(tu.user, tu.user.Generations[0], hgen2), make([]byte, 64)),
		// The signature in the other form.
		"hybrid user, Ed25519 signature":   signUserRaw(t, hu.user, hu.root, true),
		"hybrid user, 3372-byte signature": encodeUserRaw(t, hu.user, hu.user.Signature[:3372]),
		"Ed25519 user, hybrid signature": encodeUserRaw(t, tu.user, append(append([]byte(nil), tu.user.Signature...),
			make([]byte, keys.MLDSASignatureSize)...)),
		// Field 5 removed or replaced.
		"field 5 removed":  encodeUserRaw(t, &User{ID: hu.user.ID, RootPub: hu.user.RootPub, Generations: g}, hu.user.Signature),
		"field 5 replaced": encodeUserRaw(t, &User{ID: hu.user.ID, RootPub: hu.user.RootPub, Generations: g, RootMLDSAPub: mlOther}, hu.user.Signature),
		// Field 5 added to a user without it.
		"field 5 added": encodeUserRaw(t, &User{ID: tu.user.ID, RootPub: tu.user.RootPub, Generations: tu.user.Generations, RootMLDSAPub: mlOther}, tu.user.Signature),
		// Generations of another hybrid user.
		"generation of another root": signUserRaw(t, withGens(hu.user, g[0], other.user.Generations[1]), hu.root, false),
	}
	for name, data := range cases {
		_, err := DecodeUser(data)
		if err == nil {
			t.Fatalf("%s accepted", name)
		}
		t.Logf("%s: %v", name, err)
	}
	// Rev-57-1 N3: the error of keys is passed on with ErrRecord.
	for _, name := range []string{"hybrid user, Ed25519 generation 2", "hybrid user, Ed25519 generation 1", "Ed25519 user, hybrid generation 2"} {
		_, err := DecodeUser(cases[name])
		if !errors.Is(err, ErrRecord) || !errors.Is(err, keys.ErrForm) {
			t.Fatalf("%s: %v, want ErrRecord and keys.ErrForm", name, err)
		}
	}
	// The length of the signature follows from field 5 and is checked
	// before any signature (3.8, 3.5 rule 8): a format error, not a
	// failed signature.
	for _, name := range []string{"hybrid user, Ed25519 signature", "hybrid user, 3372-byte signature", "Ed25519 user, hybrid signature", "field 5 removed", "field 5 added"} {
		if _, err := DecodeUser(cases[name]); !errors.Is(err, ErrRecord) || errors.Is(err, keys.ErrSignature) {
			t.Fatalf("%s: %v, want ErrRecord before any signature", name, err)
		}
	}
	if _, err := DecodeUser(cases["generation of another root"]); !errors.Is(err, ErrRecord) || !errors.Is(err, keys.ErrSignature) {
		t.Fatalf("generation of another root: %v", err)
	}
	// Rev-59-2 N1: User.Encode checks what DecodeUser checks, in every
	// run (TestUserHybridGenerationLimit, which also encodes, is skipped
	// with -short): a flipped bit in either part of the hybrid signature
	// is keys.ErrSignature, an Ed25519 generation in a hybrid user is
	// keys.ErrForm.
	for _, pos := range []int{0, 64, keys.HybridSignatureSize - 1} {
		f := *hu.user
		f.Signature = bytes.Clone(hu.user.Signature)
		f.Signature[pos] ^= 1
		if _, err := f.Encode(); !errors.Is(err, keys.ErrSignature) {
			t.Fatalf("Encode with signature bit %d flipped: %v, want keys.ErrSignature", pos, err)
		}
	}
	edUser := withGens(hu.user, g[0], edGen(hu.root.Ed25519, d, 2))
	if _, err := edUser.Encode(); !errors.Is(err, ErrRecord) || !errors.Is(err, keys.ErrForm) {
		t.Fatalf("Encode of a hybrid user with an Ed25519 generation: %v, want ErrRecord and keys.ErrForm", err)
	}
	// Field 5 of the wrong length is rejected by the schema.
	short := bytes.Replace(data, hu.user.RootMLDSAPub.Bytes(), hu.user.RootMLDSAPub.Bytes()[:100], 1)
	if _, err := DecodeUser(short); err == nil {
		t.Fatal("short field 5")
	}
}

// TestUserVerifyRejectsHybrid (Rev-57-1 N4, PLAN 17 "Umsetzung",
// Vorgabe 5): User.Verify checks only the Ed25519 form and rejects a
// hybrid user.rec, whatever its signature; VerifyHybrid is the check of
// the hybrid form.
func TestUserVerifyRejectsHybrid(t *testing.T) {
	hu := newHybridUser(t, 1, 1)
	if err := hu.user.Verify(); !errors.Is(err, keys.ErrForm) {
		t.Fatalf("Verify on a hybrid user.rec: %v", err)
	}
	// Even with a valid Ed25519 signature of the old form by the
	// Ed25519 part of the root.
	c := *hu.user
	tbs, _ := c.tbs()
	c.Signature, _ = keys.Sign(hu.root.Ed25519, keys.DomainUser, tbs)
	if err := c.Verify(); !errors.Is(err, keys.ErrForm) {
		t.Fatalf("Verify with an old signature: %v", err)
	}
	if err := c.VerifyHybrid(); !errors.Is(err, keys.ErrSignature) {
		t.Fatalf("VerifyHybrid with an old signature: %v", err)
	}
	if err := hu.user.VerifyHybrid(); err != nil {
		t.Fatal(err)
	}
	if err := newTestUser(t, 2, 1).user.Verify(); err != nil {
		t.Fatal(err)
	}
}

// TestUserHybridGenerationLimit: a hybrid user has at most 64
// generations (3.8, E10 (a)), with its own error, in DecodeUser before
// any generation is decoded and in ReplaceUser before anything is read
// or written. Users without field 5 keep the limit of 1024.
func TestUserHybridGenerationLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("65 hybrid generations")
	}
	hu := newHybridUser(t, 1, MaxHybridGenerations+1)
	full := *hu.user
	full.Generations = hu.user.Generations[:MaxHybridGenerations]
	if err := full.SignHybrid(hu.root); err != nil {
		t.Fatal(err)
	}
	data64, err := full.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeUser(data64); err != nil {
		t.Fatalf("64 generations: %v", err)
	}
	if len(data64) != 433444 {
		t.Fatalf("64 hybrid generations: %d bytes (PLAN 3.8: 433444)", len(data64))
	}
	if err := hu.user.SignHybrid(hu.root); !errors.Is(err, ErrHybridGenerations) || !errors.Is(err, ErrRecord) {
		t.Fatalf("65 generations signed: %v", err)
	}
	over := signUserRaw(t, hu.user, hu.root, false)
	if _, err := DecodeUser(over); !errors.Is(err, ErrHybridGenerations) || !errors.Is(err, ErrRecord) {
		t.Fatalf("65 generations decoded: %v", err)
	}
	if len(over) > MaxUserFile {
		t.Fatal("65 generations do not fit the file")
	}
	// A record with 65 generations is rejected before its generations
	// are decoded: here they are not even valid records.
	gens := make([]*rec.Record, MaxHybridGenerations+1)
	for i := range gens {
		gens[i] = rec.New(keys.GenerationCertSchema).SetU32(1, 0).SetBytes(2, make([]byte, 32)).SetBytes(3, make([]byte, 32)).SetI64(4, 0)
	}
	b, err := rec.New(UserSchema).SetBytes(1, hu.user.ID[:]).SetBytes(2, hu.user.RootPub).SetList(3, gens).
		SetBytes(4, make([]byte, keys.HybridSignatureSize)).SetBytes(5, hu.user.RootMLDSAPub.Bytes()).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeUser(b); !errors.Is(err, ErrHybridGenerations) {
		t.Fatalf("limit not checked first: %v", err)
	}

	// ReplaceUser: the 65th generation is refused with its own error,
	// the stored record is unchanged.
	s, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser(&full); err != nil {
		t.Fatal(err)
	}
	// Correctly signed by the root, only the count is too high.
	signed := *hu.user
	tbs, err := signed.tbs()
	if err != nil {
		t.Fatal(err)
	}
	if signed.Signature, err = keys.SignHybrid(hu.root, keys.DomainUser, tbs); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encodeUserRaw(t, &signed, signed.Signature), over) {
		t.Fatal("signature of the 65 generations")
	}
	if _, err := s.ReplaceUser(&signed); !errors.Is(err, ErrHybridGenerations) {
		t.Fatalf("ReplaceUser with 65 generations: %v", err)
	}
	if _, raw, err := s.ReadUser(full.ID); err != nil || !bytes.Equal(raw, data64) {
		t.Fatal("stored user.rec changed")
	}
	// Without field 5 the limit stays 1024.
	tu := newTestUser(t, 2, MaxHybridGenerations+1)
	if _, err := DecodeUser(mustEncode(t, tu.user)); err != nil {
		t.Fatal(err)
	}
}

// TestReplaceUserHybrid: a hybrid user is extended by exactly one hybrid
// generation; field 5 must stay equal like root_pub.
func TestReplaceUserHybrid(t *testing.T) {
	s, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	hu := newHybridUser(t, 1, 2)
	one := *hu.user
	one.Generations = hu.user.Generations[:1]
	if err := one.SignHybrid(hu.root); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser(&one); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReplaceUser(hu.user); err != nil {
		t.Fatal(err)
	}
	got, _, err := s.ReadUser(hu.user.ID)
	if err != nil || !got.IsHybrid() || len(got.Generations) != 2 {
		t.Fatal(err)
	}
	// Another ML-DSA root under the same Ed25519 root and ID: refused
	// (field 5 never changes). Its generations differ as well, because
	// they are signed by the root.
	other := newHybridUser(t, 2, 3)
	mixed := &keys.HybridPrivateKey{Ed25519: hu.root.Ed25519, MLDSA: other.root.MLDSA}
	seed := keys.Seed{1, 0x59}
	d := keys.DeriveUser(&seed)
	defer d.Zero()
	u := &User{ID: hu.user.ID, RootPub: hu.user.RootPub, RootMLDSAPub: mixed.Public().MLDSA}
	for g := uint32(1); g <= 3; g++ {
		c, _, _, _ := hybridGen(t, d, mixed, g)
		u.Generations = append(u.Generations, c)
	}
	if err := u.SignHybrid(mixed); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReplaceUser(u); !errors.Is(err, ErrExists) {
		t.Fatalf("field 5 changed: %v", err)
	}
	if !sameRootMLDSA(nil, nil) || sameRootMLDSA(nil, hu.user.RootMLDSAPub) || sameRootMLDSA(hu.user.RootMLDSAPub, nil) ||
		sameRootMLDSA(hu.user.RootMLDSAPub, other.user.RootMLDSAPub) || !sameRootMLDSA(hu.user.RootMLDSAPub, got.RootMLDSAPub) {
		t.Fatal("sameRootMLDSA")
	}
}

// TestRecoveryPubField4: field 4 (the hybrid unwrap key) is required in
// every recovery-pub (2.4, 3.8); a record without it is rejected, the
// only exception from "existing data stays readable" (A2).
func TestRecoveryPubField4(t *testing.T) {
	p := testRecoveryPub(t, 1)
	data, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 1343 {
		t.Fatalf("recovery-pub: %d bytes (PQ-ENTWURF 2.7: 1343)", len(data))
	}
	// The key is the hybrid unwrap key of generation 1 of the seed.
	seed := keys.Seed{1}
	d := keys.DeriveUser(&seed)
	defer d.Zero()
	uh, _ := d.UnwrapKeyHybrid(RecoveryGen)
	if !bytes.Equal(p.UnwrapHybridPub.Bytes(), uh.PublicKey().Bytes()) {
		t.Fatal("field 4 of the test record")
	}
	without, _ := rec.New(RecoveryPubSchema).SetBytes(1, p.ID[:]).SetBytes(2, p.UnwrapPub.Bytes()).SetBytes(3, p.IdentityPub).Encode()
	// Rejected as a missing field, before any key is parsed (the text
	// pins it: a parser of an empty key would reject it as well).
	if _, err := DecodeRecoveryPub(without); !errors.Is(err, ErrRecovery) || !strings.Contains(err.Error(), "(field 4)") {
		t.Fatalf("record without field 4: %v", err)
	}
	enc4 := func(k []byte) []byte {
		b, err := rec.New(RecoveryPubSchema).SetBytes(1, p.ID[:]).SetBytes(2, p.UnwrapPub.Bytes()).SetBytes(3, p.IdentityPub).SetBytes(4, k).Encode()
		if err != nil {
			return nil
		}
		return b
	}
	// Rev-59-2 N3: every case states where it is refused, nothing is
	// skipped: a wrong length by the schema (rec refuses to encode it,
	// and the decoder applies the same schema), a key of the right length
	// that does not parse by DecodeRecoveryPub.
	for name, k := range map[string][]byte{
		"1215":      uh.PublicKey().Bytes()[:1215],
		"1217":      append(uh.PublicKey().Bytes(), 0),
		"X25519 32": p.UnwrapPub.Bytes(),
	} {
		if enc4(k) != nil {
			t.Fatalf("%s: the schema encodes field 4 of %d bytes", name, len(k))
		}
	}
	for name, k := range map[string][]byte{
		"zero key": make([]byte, 1216),
		"junk key": bytes.Repeat([]byte{0xff}, 1216),
	} {
		b := enc4(k)
		if b == nil {
			t.Fatalf("%s: not encodable", name)
		}
		if _, err := DecodeRecoveryPub(b); !errors.Is(err, ErrRecovery) {
			t.Fatalf("%s: %v, want ErrRecovery", name, err)
		}
	}
	dh, err := hpke.NewDHKEMPublicKey(p.UnwrapPub)
	if err != nil {
		t.Fatal(err)
	}
	zero, err := hpke.MLKEM768X25519().NewPublicKey(make([]byte, 1216))
	if err != nil {
		t.Fatal(err)
	}
	for name, k := range map[string]hpke.PublicKey{"none": nil, "DHKEM": dh, "zero": zero} {
		c := *p
		c.UnwrapHybridPub = k
		if _, err := c.Encode(); !errors.Is(err, ErrRecovery) {
			t.Fatalf("%s encoded: %v", name, err)
		}
	}
	// Changing only field 4 changes the fingerprint (K3 point 3).
	c := *p
	c.UnwrapHybridPub = hybridKEM(t, 9).PublicKey()
	f1, _ := p.Fingerprint()
	f2, _ := c.Fingerprint()
	if f1 == f2 {
		t.Fatal("fingerprint does not cover field 4")
	}
	// The store reads a file without field 4 as invalid.
	s, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	MkdirAll(filepath.Dir(s.RecoveryPubFile(ID{5}, p.ID)))
	os.WriteFile(s.RecoveryPubFile(ID{5}, p.ID), without, 0o600)
	if _, _, err := s.ReadRecoveryPub(ID{5}, p.ID); !errors.Is(err, ErrRecovery) {
		t.Fatalf("file without field 4: %v", err)
	}
}

// TestWrapAcceptHybrid: field 6 of wrap-accept has the form of the
// suite of the epoch (3.5 rule 7); the verifier gets the suite and the
// signer and never chooses the form by the length.
func TestWrapAcceptHybrid(t *testing.T) {
	hu := newHybridUser(t, 1, 1)
	tu := newTestUser(t, 2, 1)
	a2 := &WrapAccept{MailboxID: ID{1}, Epoch: 2, UserID: hu.user.ID, WrapHash: [32]byte{3}, UserGen: 1}
	if err := a2.SignHybrid(hu.identity); err != nil {
		t.Fatal(err)
	}
	data, err := a2.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeWrapAccept(data)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := got.Encode(); !bytes.Equal(again, data) {
		t.Fatal("not byte-identical")
	}
	a1 := testAccept(t, tu)
	d1 := mustEncode(t, a1)
	if len(data) != len(d1)+keys.MLDSASignatureSize {
		t.Fatalf("hybrid wrap-accept: %d bytes, Ed25519 %d", len(data), len(d1))
	}
	tuKey := keys.SignerKey{Ed25519: tu.identity.Public().(ed25519.PublicKey)}
	if err := got.VerifyBy(envelope.Suite2, hu.signer()); err != nil {
		t.Fatal(err)
	}
	if err := a1.VerifyBy(envelope.Suite1, tuKey); err != nil {
		t.Fatal(err)
	}
	edPart := keys.SignerKey{Ed25519: hu.signer().Ed25519}
	for name, c := range map[string]struct {
		a      *WrapAccept
		suite  envelope.Suite
		signer keys.SignerKey
		want   error
	}{
		"suite 1, hybrid signer":            {got, envelope.Suite1, hu.signer(), keys.ErrForm},
		"suite 2, Ed25519 part":             {got, envelope.Suite2, edPart, keys.ErrForm},
		"suite 1, Ed25519 part":             {got, envelope.Suite1, edPart, keys.ErrForm},
		"suite 2, Ed25519 acceptance":       {a1, envelope.Suite2, tu.signerAsHybrid(t), keys.ErrForm},
		"suite 2, Ed25519 acceptance, Ed":   {a1, envelope.Suite2, tuKey, keys.ErrForm},
		"suite 3":                           {got, 3, hu.signer(), ErrRecord},
		"suite 0":                           {a1, 0, tuKey, ErrRecord},
		"suite 2, another hybrid signer":    {got, envelope.Suite2, newHybridUser(t, 3, 1).signer(), keys.ErrSignature},
		"suite 1, Ed25519 signer, Ed25519 ": {a1, envelope.Suite1, edPart, keys.ErrSignature},
	} {
		if err := c.a.VerifyBy(c.suite, c.signer); !errors.Is(err, c.want) {
			t.Fatalf("%s: %v, want %v", name, err, c.want)
		}
	}
	// The old check sees only Ed25519 and never accepts the hybrid form,
	// not even with the Ed25519 part of the key.
	if err := got.Verify(hu.signer().Ed25519); !errors.Is(err, keys.ErrSignature) {
		t.Fatalf("old Verify on a hybrid acceptance: %v", err)
	}
	// The Ed25519 part of the hybrid signature alone, as an Ed25519
	// acceptance, is no valid signature of the old form.
	ed := *got
	ed.Signature = got.Signature[:64]
	if err := ed.Verify(hu.signer().Ed25519); !errors.Is(err, keys.ErrSignature) {
		t.Fatal("Ed25519 part accepted as old signature")
	}
	if err := ed.VerifyBy(envelope.Suite2, hu.signer()); !errors.Is(err, keys.ErrForm) {
		t.Fatal("Ed25519 part accepted in suite 2")
	}
	// Lengths of neither form.
	for _, n := range []int{0, 63, 65, 3372, 3309} {
		c := *got
		c.Signature = make([]byte, n)
		if _, err := c.Encode(); !errors.Is(err, ErrRecord) {
			t.Fatalf("encoded with %d bytes", n)
		}
		r := c.record(true)
		if n == 0 {
			r = c.record(false)
		}
		b, err := r.Encode()
		if err != nil {
			continue
		}
		if _, err := DecodeWrapAccept(b); err == nil {
			t.Fatalf("decoded with %d bytes", n)
		}
	}
}

// TestCheckpointHybrid: the signature of a checkpoint has the form of
// the identity of the user (3.5 rule 8).
func TestCheckpointHybrid(t *testing.T) {
	hu := newHybridUser(t, 1, 1)
	tu := newTestUser(t, 2, 1)
	c := &Checkpoint{UserID: hu.user.ID, DeviceID: ID{5}, Origin: "o", Size: 3, RootHash: [32]byte{1}, HeadTime: 9, UserGen: 1}
	if err := c.SignHybrid(hu.identity); err != nil {
		t.Fatal(err)
	}
	data := mustEncode(t, c)
	got, err := DecodeCheckpoint(data)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := got.Encode(); !bytes.Equal(again, data) {
		t.Fatal("not byte-identical")
	}
	if err := got.VerifyBy(hu.signer()); err != nil {
		t.Fatal(err)
	}
	c1 := testCheckpoint(t, tu, ID{5})
	tuKey := keys.SignerKey{Ed25519: tu.identity.Public().(ed25519.PublicKey)}
	if err := c1.VerifyBy(tuKey); err != nil {
		t.Fatal(err)
	}
	if err := got.VerifyBy(keys.SignerKey{Ed25519: hu.signer().Ed25519}); !errors.Is(err, keys.ErrForm) {
		t.Fatalf("hybrid checkpoint, Ed25519 signer: %v", err)
	}
	if err := c1.VerifyBy(tu.signerAsHybrid(t)); !errors.Is(err, keys.ErrForm) {
		t.Fatalf("Ed25519 checkpoint, hybrid signer: %v", err)
	}
	if err := got.Verify(hu.signer().Ed25519); !errors.Is(err, keys.ErrSignature) {
		t.Fatalf("old Verify on a hybrid checkpoint: %v", err)
	}
	bad := *got
	bad.Signature = bytes.Clone(got.Signature)
	bad.Signature[100] ^= 1
	if err := bad.VerifyBy(hu.signer()); !errors.Is(err, keys.ErrSignature) {
		t.Fatal("broken ML-DSA part")
	}
	bad.Signature = append(bytes.Clone(got.Signature), 0)
	if _, err := bad.Encode(); !errors.Is(err, ErrRecord) {
		t.Fatal("3374 bytes encoded")
	}
}

// TestAddressHybrid: the signature of an address assignment has the
// form of the admin key (3.5 rule 8).
func TestAddressHybrid(t *testing.T) {
	seed := keys.Seed{7}
	p := keys.DerivePlatform(&seed)
	defer p.Zero()
	admin, err := p.HybridAdminKey(1)
	if err != nil {
		t.Fatal(err)
	}
	adminKey := keys.SignerKey{Ed25519: admin.Public().Ed25519, MLDSA: admin.Public().MLDSA}
	a := &AddressAssignment{Address: "a@b.c", MailboxID: ID{1}, ValidFrom: 1, AdminGen: 1}
	if err := a.SignHybrid(admin); err != nil {
		t.Fatal(err)
	}
	data := mustEncode(t, a)
	got, err := DecodeAddressAssignment(data)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := got.Encode(); !bytes.Equal(again, data) {
		t.Fatal("not byte-identical")
	}
	if err := got.VerifyBy(adminKey); err != nil {
		t.Fatal(err)
	}
	if err := got.VerifyBy(keys.SignerKey{Ed25519: adminKey.Ed25519}); !errors.Is(err, keys.ErrForm) {
		t.Fatalf("hybrid assignment, Ed25519 key: %v", err)
	}
	if err := got.Verify(adminKey.Ed25519); !errors.Is(err, keys.ErrSignature) {
		t.Fatalf("old Verify: %v", err)
	}
	ed := &AddressAssignment{Address: "a@b.c", MailboxID: ID{1}, ValidFrom: 1, AdminGen: 1}
	if err := ed.Sign(admin.Ed25519); err != nil {
		t.Fatal(err)
	}
	if err := ed.VerifyBy(keys.SignerKey{Ed25519: adminKey.Ed25519}); err != nil {
		t.Fatal(err)
	}
	if err := ed.VerifyBy(adminKey); !errors.Is(err, keys.ErrForm) {
		t.Fatalf("Ed25519 assignment, hybrid key: %v", err)
	}
	r, _ := rec.New(AddressSchema).SetString(1, "a@b.c").SetBytes(2, a.MailboxID[:]).SetI64(3, 1).SetU32(4, 1).SetBytes(5, make([]byte, 100)).Encode()
	if _, err := DecodeAddressAssignment(r); !errors.Is(err, ErrRecord) {
		t.Fatal("100-byte signature decoded")
	}
}

// TestPlatformKeyHybrid: field 4 of a private platform key file is
// required exactly with a hybrid pin and forbidden otherwise (3.8); the
// caller names the expected form, the existing reader rejects field 4.
func TestPlatformKeyHybrid(t *testing.T) {
	seed := keys.Seed{7}
	p := keys.DerivePlatform(&seed)
	defer p.Zero()
	ingest, err := p.HybridIngestKey(2)
	if err != nil {
		t.Fatal(err)
	}
	a, err := EncodeHybridPlatformKey(KeyRoleIngest, 2, ingest)
	if err != nil {
		t.Fatal(err)
	}
	b, err := EncodeHybridPlatformKey(KeyRoleIngest, 2, ingest)
	if err != nil || !bytes.Equal(a, b) {
		t.Fatal("second encoding differs")
	}
	role, gen, back, err := DecodeHybridPlatformKey(a)
	if err != nil || role != KeyRoleIngest || gen != 2 || !back.Public().Equal(ingest.Public()) {
		t.Fatalf("round trip: %v", err)
	}
	if again, _ := EncodeHybridPlatformKey(role, gen, back); !bytes.Equal(again, a) {
		t.Fatal("not byte-identical")
	}
	ed, _ := EncodePlatformKey(KeyRoleIngest, 2, ingest.Ed25519)
	if len(a) != len(ed)+37 {
		t.Fatalf("hybrid key file: %d bytes, Ed25519 %d", len(a), len(ed))
	}
	if _, _, _, err := DecodePlatformKey(a); !errors.Is(err, keys.ErrForm) || !errors.Is(err, ErrRecord) {
		t.Fatalf("existing reader on a hybrid key file: %v", err)
	}
	if _, _, _, err := DecodeHybridPlatformKey(ed); !errors.Is(err, keys.ErrForm) || !errors.Is(err, ErrRecord) {
		t.Fatalf("hybrid reader on an Ed25519 key file: %v", err)
	}
	if _, _, k, err := DecodePlatformKey(ed); err != nil || !k.Equal(ingest.Ed25519) {
		t.Fatal(err)
	}
	for name, k := range map[string]*keys.HybridPrivateKey{
		"nil":        nil,
		"no ML-DSA":  {Ed25519: ingest.Ed25519},
		"no Ed25519": {MLDSA: ingest.MLDSA},
	} {
		if _, err := EncodeHybridPlatformKey(KeyRoleIngest, 2, k); !errors.Is(err, ErrRecord) {
			t.Fatalf("%s encoded: %v", name, err)
		}
	}
	if _, err := EncodeHybridPlatformKey(KeyRoleIngest, 0, ingest); !errors.Is(err, ErrRecord) {
		t.Fatal("generation 0")
	}
	bad, _ := rec.New(PlatformKeySchema).SetU8(1, 3).SetU32(2, 1).SetBytes(3, make([]byte, 32)).SetBytes(4, make([]byte, 32)).Encode()
	if _, _, _, err := DecodeHybridPlatformKey(bad); !errors.Is(err, ErrRecord) {
		t.Fatal("role 3")
	}
}

// TestPlatformPubHybrid: the platform files <role>-<gen>.pub hold
// Ed25519 || ML-DSA-65 (1984 bytes) for a hybrid key and are compared
// with both keys; otherwise 32 bytes as before (section 4, 3.8). The form
// comes from the certificate, never from the length of the file.
func TestPlatformPubHybrid(t *testing.T) {
	seed := keys.Seed{7}
	p := keys.DerivePlatform(&seed)
	defer p.Zero()
	identity, _ := p.HybridIdentityKey(1)
	admin, _ := p.HybridAdminKey(1)
	cert, err := keys.NewHybridPlatformCert(identity, 1, keys.RoleAdmin, 1, admin.Public(), 1)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := p.HybridAdminKey(2)
	edIdentity, _ := p.IdentityKey(1)
	edAdmin, _ := p.AdminKey(1)
	edCert, err := keys.NewPlatformCert(edIdentity, 1, keys.RoleAdmin, 1, edAdmin.Public().(ed25519.PublicKey), 1)
	if err != nil {
		t.Fatal(err)
	}
	hybridPub := PlatformPubBytes(cert.Key())
	if len(hybridPub) != 1984 || !bytes.Equal(hybridPub[:32], admin.Public().Ed25519) || !bytes.Equal(hybridPub[32:], admin.Public().MLDSA.Bytes()) {
		t.Fatal("PlatformPubBytes of a hybrid key")
	}
	if len(PlatformPubBytes(edCert.Key())) != 32 {
		t.Fatal("PlatformPubBytes of an Ed25519 key")
	}
	cases := []struct {
		name string
		cert *keys.PlatformCert
		pub  []byte
		ok   bool
	}{
		{"hybrid, both keys", cert, hybridPub, true},
		{"hybrid, only Ed25519", cert, hybridPub[:32], false},
		{"hybrid, other ML-DSA key", cert, append(append([]byte(nil), hybridPub[:32]...), other.Public().MLDSA.Bytes()...), false},
		{"hybrid, other Ed25519 key", cert, append(append([]byte(nil), other.Public().Ed25519...), hybridPub[32:]...), false},
		{"hybrid, one byte more", cert, append(append([]byte(nil), hybridPub...), 0), false},
		{"hybrid, one byte less", cert, hybridPub[:1983], false},
		{"Ed25519, 32 bytes", edCert, PlatformPubBytes(edCert.Key()), true},
		{"Ed25519 cert, hybrid file", edCert, append(append([]byte(nil), PlatformPubBytes(edCert.Key())...), admin.Public().MLDSA.Bytes()...), false},
	}
	for i, c := range cases {
		s, err := Init(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		certData := mustEncode(t, c.cert)
		if err := s.WritePlatformFile(PlatformFileName("admin", 1, "cert"), certData); err != nil {
			t.Fatal(err)
		}
		if err := s.WritePlatformFile(PlatformFileName("admin", 1, "pub"), c.pub); err != nil {
			t.Fatal(err)
		}
		got, raw, err := s.ReadPlatformCertRaw(keys.RoleAdmin, 1)
		if c.ok != (err == nil) {
			t.Fatalf("%d %s: %v", i, c.name, err)
		}
		if !c.ok {
			if !errors.Is(err, ErrRecord) {
				t.Fatalf("%s: %v", c.name, err)
			}
			continue
		}
		if !bytes.Equal(raw, certData) || got.IsHybrid() != c.cert.IsHybrid() {
			t.Fatal(c.name)
		}
	}
	if PlatformPubMatches(hybridPub, keys.SignerKey{}) || PlatformPubMatches(nil, edCert.Key()) {
		t.Fatal("PlatformPubMatches without key or data")
	}
}
