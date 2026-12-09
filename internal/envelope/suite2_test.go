package envelope

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/rec"
)

// Tests of suite 2 (specification 1.5: 3.1, 3.2, 3.4, 3.5 rules 1, 2 and
// 7, 3.7, 3.8; PQ-ENTWURF 2.6 and 2.14). All keys are fixed; the
// encapsulation of crypto/hpke is the only nondeterministic part.

// hybridKEMKey returns a fixed MLKEM768-X25519 private key.
func hybridKEMKey(t testing.TB, label string) hpke.PrivateKey {
	t.Helper()
	s := sha256.Sum256([]byte("envelope test mlkem768x25519 " + label))
	k, err := hpke.MLKEM768X25519().NewPrivateKey(s[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// hybridSigner returns a fixed hybrid signing key: Ed25519 from edKey
// and an ML-DSA-65 key.
func hybridSigner(t testing.TB, label string) *keys.HybridPrivateKey {
	t.Helper()
	s := sha256.Sum256([]byte("envelope test mldsa65 " + label))
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), s[:])
	if err != nil {
		t.Fatal(err)
	}
	return &keys.HybridPrivateKey{Ed25519: edKey(label), MLDSA: ml}
}

var (
	contentKey2 = func(t testing.TB) hpke.PrivateKey { return hybridKEMKey(t, "epoch content") }
	ingestKey2  = func(t testing.TB) *keys.HybridPrivateKey { return hybridSigner(t, "ingest") }
)

func testRecipient2(t testing.TB) Recipient {
	return Recipient{Type: RecipientEpochContent, ID: epochID, Gen: 1, HybridPublicKey: contentKey2(t).PublicKey()}
}

func testRecipientKey2(t testing.TB) RecipientKey {
	return RecipientKey{Type: RecipientEpochContent, ID: epochID, Gen: 1, HybridPrivateKey: contentKey2(t)}
}

func testSigner2(t testing.TB) *Signer {
	k := ingestKey2(t)
	return &Signer{Type: SignerIngest, ID: id16("ingest"), Gen: 1, Key: k.Ed25519, MLDSA: k.MLDSA}
}

func resolveIngest2(t testing.TB) func(SignerRef) (*keys.HybridPublicKey, error) {
	pub := ingestKey2(t).Public()
	return func(ref SignerRef) (*keys.HybridPublicKey, error) {
		if ref.Type == SignerIngest && ref.ID == id16("ingest") && ref.Gen == 1 {
			return pub, nil
		}
		return nil, errors.New("unknown signer")
	}
}

func seal2(t testing.TB, hdr Header, plaintext []byte, signed bool) []byte {
	t.Helper()
	opts := &SealOptions{Suite: Suite2, Rand: fixedRand(2)}
	if signed {
		opts.Signer = testSigner2(t)
	}
	data, err := Seal(hdr, []Recipient{testRecipient2(t)}, plaintext, opts)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func openOpts2(t testing.TB, signed bool) OpenOptions {
	o := OpenOptions{ExpectedSuite: Suite2, Key: testRecipientKey2(t)}
	if signed {
		o.ResolveHybridSigner = resolveIngest2(t)
	} else {
		o.AllowUnsigned = true
	}
	return o
}

// expectFail opens data with opts and checks that it fails with every
// error of want and returns nothing.
func expectFail(t testing.TB, data []byte, opts OpenOptions, want ...error) {
	t.Helper()
	f, pt, err := Open(data, opts)
	if err == nil {
		t.Fatalf("expected %v, got success", want)
	}
	for _, w := range want {
		if !errors.Is(err, w) {
			t.Fatalf("expected %v, got %v", w, err)
		}
	}
	if f != nil || pt != nil {
		t.Fatal("nothing may be returned on error")
	}
}

func TestSuite2RoundTrip(t *testing.T) {
	for _, n := range []int{0, 1, 31, ChunkSize - 1, ChunkSize, ChunkSize + 1, 2*ChunkSize + 1} {
		for _, signed := range []bool{false, true} {
			kind := KindMail
			if signed {
				kind = KindMeta
			}
			pt := pattern(n)
			data := seal2(t, testHeader(kind), pt, signed)
			f, got, err := Open(data, openOpts2(t, signed))
			if err != nil {
				t.Fatalf("%d bytes, signed %v: %v", n, signed, err)
			}
			if !bytes.Equal(got, pt) {
				t.Fatalf("%d bytes: plaintext differs", n)
			}
			if f.Suite != Suite2 || data[5] != 2 {
				t.Fatalf("suite %d, preamble byte %d", f.Suite, data[5])
			}
			if len(f.Recipients) != 1 || len(f.Recipients[0].Enc) != encSizeSuite2 || len(f.Recipients[0].WrappedKey) != wrappedKeySize {
				t.Fatal("recipient entry lengths")
			}
			if signed {
				if len(f.Trailer.Signature) != keys.HybridSignatureSize {
					t.Fatalf("signature of %d bytes", len(f.Trailer.Signature))
				}
				// 3436 bytes (PQ-ENTWURF 2.1), below the limit of suite 2
				// and above that of suite 1.
				if len(f.trailerBytes) != 3436 || len(f.trailerBytes) > MaxTrailerSizeSuite2 || len(f.trailerBytes) <= MaxTrailerSize {
					t.Fatalf("trailer of %d bytes", len(f.trailerBytes))
				}
			} else if f.Trailer != nil {
				t.Fatal("unsigned file has a trailer")
			}
			if !bytes.Equal(f.Bytes(), data) {
				t.Fatal("re-serialization differs")
			}
		}
	}
}

// TestSuite2Sizes checks the sizes of PQ-ENTWURF 2.1 and PLAN 3.1: a
// recipient entry of 1238 bytes, four entries in 5002 bytes, the growth
// of an unsigned file by 1088 bytes against suite 1.
func TestSuite2Sizes(t *testing.T) {
	var recs []Recipient
	var keysR []RecipientKey
	for i := 1; i <= MaxRecipients; i++ {
		k := hybridKEMKey(t, string(rune('a'+i)))
		recs = append(recs, Recipient{Type: RecipientType(i), ID: id16("r"), Gen: uint32(i), HybridPublicKey: k.PublicKey()})
		keysR = append(keysR, RecipientKey{Type: RecipientType(i), ID: id16("r"), Gen: uint32(i), HybridPrivateKey: k})
	}
	data, err := Seal(testHeader(KindWrap), recs, []byte("x"), &SealOptions{Suite: Suite2, Signer: testSigner2(t)})
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.recipientBytes) != 5002 {
		t.Fatalf("recipient section of four entries: %d bytes", len(f.recipientBytes))
	}
	for i, r := range f.recipientRanges() {
		if r[1]-r[0] != 1238 {
			t.Fatalf("entry %d: %d bytes", i, r[1]-r[0])
		}
	}
	for _, k := range keysR {
		if pt, err := f.Decrypt(k); err != nil || string(pt) != "x" {
			t.Fatalf("recipient %d: %v", k.Type, err)
		}
	}
	s1 := seal(t, testHeader(KindMail), []byte("x"), false)
	s2 := seal2(t, testHeader(KindMail), []byte("x"), false)
	if len(s2)-len(s1) != 1088 {
		t.Fatalf("suite 2 adds %d bytes to an unsigned file", len(s2)-len(s1))
	}
}

// TestSuite2Limits: the limits of 3.8 and PQ-ENTWURF 2.14. The trailer
// limit of suite 1 stays 1024 bytes, suite 2 has 4096; MaxFileSize grows
// by 3072 bytes, and a file of suite 1 keeps the former limit.
func TestSuite2Limits(t *testing.T) {
	if MaxTrailerSize != 1024 || MaxTrailerSizeSuite2 != 4096 {
		t.Fatal("trailer limits")
	}
	// The value of MaxFileSize before version 1.5.
	const before = PreambleSize + 4 + MaxHeaderSize + 4 + MaxRecipientsSize +
		MaxBlocks*(elemHeaderSize+MaxBlockSize) + elemHeaderSize + 1024
	if before != 52467123 || maxFileSizeSuite1 != before || MaxFileSize != before+3072 {
		t.Fatalf("file limits: before %d, suite 1 %d, MaxFileSize %d", before, maxFileSizeSuite1, MaxFileSize)
	}
	if Suite1.maxFileSize() != before || Suite2.maxFileSize() != MaxFileSize {
		t.Fatal("file limit per suite")
	}
	for _, s := range []Suite{Suite1, Suite2} {
		big := make([]byte, s.maxFileSize()+1)
		copy(big, []byte{'G', 'O', 'M', 'L', 1, byte(s)})
		if _, err := Parse(big); !errors.Is(err, ErrTooLarge) {
			t.Fatalf("suite %d: oversized file: %v", s, err)
		}
	}
	// A file of suite 1 exactly at MaxFileSize of suite 2 is too large
	// for suite 1 before anything else is looked at.
	big := make([]byte, MaxFileSize)
	copy(big, "GOML\x01\x01")
	if _, err := Parse(big); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("suite 1 file above its limit: %v", err)
	}
}

// TestSuite2TrailerLimit: the limit of the trailer element follows from
// the suite byte, checked on the length field before the trailer is
// read or decoded (no allocation for it).
func TestSuite2TrailerLimit(t *testing.T) {
	p1 := split(t, seal(t, testHeader(KindMeta), []byte("x"), true))
	p2 := split(t, seal2(t, testHeader(KindMeta), []byte("x"), true))
	cases := []struct {
		name string
		data []byte
		err  error
	}{
		{"suite 1, 1025 bytes", p1.with(func(p *parts) { p.trailer = make([]byte, MaxTrailerSize+1) }).build(), ErrTrailerSize},
		{"suite 1, hybrid trailer", p1.with(func(p *parts) { p.trailer = p2.trailer }).build(), ErrTrailerSize},
		{"suite 2, 4097 bytes", p2.with(func(p *parts) { p.trailer = make([]byte, MaxTrailerSizeSuite2+1) }).build(), ErrTrailerSize},
		// Task 59: exactly at the limit of suite 1 the length is no
		// error of size either (kills a limit of 1023 for suite 1).
		{"suite 1, 1024 bytes of garbage", p1.with(func(p *parts) { p.trailer = make([]byte, MaxTrailerSize) }).build(), ErrTrailer},
		{"suite 1, 1023 bytes of garbage", p1.with(func(p *parts) { p.trailer = make([]byte, MaxTrailerSize-1) }).build(), ErrTrailer},
		// An unknown suite is rejected before anything after the
		// preamble is read, whatever follows.
		{"suite 3 with a broken header", p1.with(func(p *parts) {
			p.preamble = append([]byte(nil), p.preamble...)
			p.preamble[5] = 3
			p.header = []byte{0xff, 0xff, 0xff}
		}).build(), ErrSuite},
		{"suite 3 with 4097 bytes of trailer", p2.with(func(p *parts) {
			p.preamble = append([]byte(nil), p.preamble...)
			p.preamble[5] = 3
			p.trailer = make([]byte, MaxTrailerSizeSuite2+1)
		}).build(), ErrSuite},
		// Within the limit of suite 2 the length is no error of size:
		// the record is decoded and rejected as a record.
		{"suite 2, 1025 bytes of garbage", p2.with(func(p *parts) { p.trailer = make([]byte, MaxTrailerSize+1) }).build(), ErrTrailer},
		{"suite 2, 4096 bytes of garbage", p2.with(func(p *parts) { p.trailer = make([]byte, MaxTrailerSizeSuite2) }).build(), ErrTrailer},
		// A length field near 2^32 is rejected on the field.
		{"suite 2, length 0xffffffff", func() []byte {
			d := p2.with(func(p *parts) { p.trailer = nil }).build()
			return append(d, ElemTrailer, 0xff, 0xff, 0xff, 0xff)
		}(), ErrTrailerSize},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := Parse(tc.data)
			if !errors.Is(err, tc.err) || f != nil {
				t.Fatalf("expected %v, got %v", tc.err, err)
			}
		})
	}
	if !errors.Is(ErrTrailerSize, ErrTrailerSize) || errors.Is(ErrTrailerSize, ErrTrailer) {
		t.Fatal("error values")
	}
}

// rawRecipients encodes entries without any check of the enc length (the
// schema allows up to 1120 bytes).
func rawRecipients(t testing.TB, entries ...RecipientEntry) []byte {
	t.Helper()
	b, err := encodeRecipients(entries)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestSuite2ParseRejects: the rejections of PQ-ENTWURF 2.6 on the
// structure, without keys.
func TestSuite2ParseRejects(t *testing.T) {
	s1 := seal(t, testHeader(KindMeta), []byte("x"), true)
	s2 := seal2(t, testHeader(KindMeta), []byte("x"), true)
	s2u := seal2(t, testHeader(KindMail), []byte("x"), false)
	p1, p2 := split(t, s1), split(t, s2)
	f1, _ := Parse(s1)
	f2, _ := Parse(s2)
	e1, e2 := f1.Recipients[0], f2.Recipients[0]
	withEnc := func(e RecipientEntry, n int) RecipientEntry {
		e.Enc = bytes.Repeat([]byte{7}, n)
		return e
	}
	tr2, err := decodeTrailerFor(p2.trailer, Suite2)
	if err != nil {
		t.Fatal(err)
	}
	trailerWith := func(tr Trailer, sig []byte) []byte {
		tr.Signature = sig
		b, err := tr.encode()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	relabel := func(data []byte, s byte) []byte {
		d := append([]byte(nil), data...)
		d[5] = s
		return d
	}
	cases := []struct {
		name string
		data []byte
		err  error
	}{
		// S2 file with an X25519 recipient (a wrapping of suite 1).
		{"suite 2 with X25519 recipient", p2.with(func(p *parts) { p.recipients = rawRecipients(t, e1) }).build(), ErrRecipients},
		{"suite 2 with X25519 and hybrid recipient", p2.with(func(p *parts) {
			e := e1
			e.Type = RecipientEpochMeta
			p.recipients = rawRecipients(t, e2, e)
		}).build(), ErrRecipients},
		// S1 file with a hybrid recipient.
		{"suite 1 with hybrid recipient", p1.with(func(p *parts) { p.recipients = rawRecipients(t, e2) }).build(), ErrRecipients},
		// Encapsulations of the wrong length.
		{"suite 2 enc 1119", p2.with(func(p *parts) { p.recipients = rawRecipients(t, withEnc(e2, 1119)) }).build(), ErrRecipients},
		{"suite 2 enc 32", p2.with(func(p *parts) { p.recipients = rawRecipients(t, withEnc(e2, 32)) }).build(), ErrRecipients},
		{"suite 2 enc 0", p2.with(func(p *parts) { p.recipients = rawRecipients(t, withEnc(e2, 0)) }).build(), ErrRecipients},
		{"suite 1 enc 33", p1.with(func(p *parts) { p.recipients = rawRecipients(t, withEnc(e1, 33)) }).build(), ErrRecipients},
		{"suite 1 enc 1120", p1.with(func(p *parts) { p.recipients = rawRecipients(t, withEnc(e1, 1120)) }).build(), ErrRecipients},
		{"suite 1 enc 31", p1.with(func(p *parts) { p.recipients = rawRecipients(t, withEnc(e1, 31)) }).build(), ErrRecipients},
		// 1121 bytes exceed MaxLen of the one schema.
		{"enc 1121 beyond the schema", p2.with(func(p *parts) { p.recipients = looseRecipients(t, 1121, e2) }).build(), ErrRecipients},
		{"suite 1 enc 1121 beyond the schema", p1.with(func(p *parts) { p.recipients = looseRecipients(t, 1121, e1) }).build(), ErrRecipients},
		// S2 file with a 64-byte trailer (Ed25519 form).
		{"suite 2 with 64-byte signature", p2.with(func(p *parts) { p.trailer = trailerWith(*tr2, tr2.Signature[:ed25519.SignatureSize]) }).build(), ErrTrailer},
		{"suite 2 with suite 1 trailer", p2.with(func(p *parts) { p.trailer = p1.trailer }).build(), ErrTrailer},
		{"suite 2 signature 3372", p2.with(func(p *parts) { p.trailer = trailerWith(*tr2, tr2.Signature[:keys.HybridSignatureSize-1]) }).build(), ErrTrailer},
		{"suite 2 signature 3309 (ML-DSA part alone)", p2.with(func(p *parts) { p.trailer = trailerWith(*tr2, tr2.Signature[ed25519.SignatureSize:]) }).build(), ErrTrailer},
		// S1 file with a signature of the length of suite 2 is rejected:
		// the trailer exceeds 1024 bytes (above), and within 1024 bytes
		// any length but 64 fails after decoding.
		{"suite 1 signature 65", p1.with(func(p *parts) { p.trailer = trailerWith(*tr2, make([]byte, 65)) }).build(), ErrTrailer},
		{"suite 1 signature 63", p1.with(func(p *parts) { p.trailer = trailerWith(*tr2, make([]byte, 63)) }).build(), ErrTrailer},
		// Change of the suite byte.
		{"suite 2 file as suite 1", relabel(s2, 1), ErrRecipients},
		{"suite 2 unsigned file as suite 1", relabel(s2u, 1), ErrRecipients},
		{"suite 2 file as suite 3", relabel(s2, 3), ErrSuite},
		{"suite 2 file as suite 0", relabel(s2, 0), ErrSuite},
		{"suite 2 file as suite 255", relabel(s2, 255), ErrSuite},
		{"suite 1 file as suite 2", relabel(s1, 2), ErrRecipients},
		{"suite 1 file as suite 3", relabel(s1, 3), ErrSuite},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := Parse(tc.data)
			if !errors.Is(err, tc.err) || f != nil {
				t.Fatalf("expected %v, got %v", tc.err, err)
			}
		})
	}
	// The exact length of the signature is checked by decodeTrailerFor
	// itself, also where Parse stops earlier at the limit.
	if _, err := decodeTrailerFor(p2.trailer, Suite1); !errors.Is(err, ErrTrailer) {
		t.Fatalf("hybrid trailer as suite 1: %v", err)
	}
	if _, err := decodeTrailerFor(p1.trailer, Suite2); !errors.Is(err, ErrTrailer) {
		t.Fatalf("Ed25519 trailer as suite 2: %v", err)
	}
	if _, err := decodeTrailerFor(p1.trailer, 3); !errors.Is(err, ErrSuite) {
		t.Fatalf("suite 3: %v", err)
	}
	if _, err := decodeRecipients(p2.recipients, Suite1); !errors.Is(err, ErrRecipients) {
		t.Fatalf("hybrid recipients as suite 1: %v", err)
	}
	if _, err := decodeRecipients(p1.recipients, Suite2); !errors.Is(err, ErrRecipients) {
		t.Fatalf("X25519 recipients as suite 2: %v", err)
	}
	if _, err := decodeRecipients(p1.recipients, 0); !errors.Is(err, ErrSuite) {
		t.Fatalf("suite 0: %v", err)
	}
}

// looseRecipients encodes one entry with an enc of n bytes under schemas
// with the same type strings but a larger maximum, as an attacker could.
func looseRecipients(t testing.TB, n int, e RecipientEntry) []byte {
	t.Helper()
	fields := append([]rec.Field(nil), RecipientSchema.Fields...)
	for i := range fields {
		if fields[i].Num == 4 {
			fields[i].MaxLen = 2 * n
		}
	}
	entry := rec.MustSchema(RecipientSchema.Type, fields...)
	list := rec.MustSchema(RecipientsSchema.Type, rec.Field{Num: 1, Name: "entries", Kind: rec.List, Elem: entry, MaxCount: MaxRecipients, Required: true})
	r := rec.New(entry).SetU8(1, uint8(e.Type)).SetBytes(2, e.ID[:]).SetU32(3, e.Gen).SetBytes(4, make([]byte, n)).SetBytes(5, e.WrappedKey)
	b, err := rec.New(list).SetList(1, []*rec.Record{r}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestSuite2OpenPolicy: Open binds the suite of the file to the expected
// suite (rule 2) and the form of the signature to the suite (rule 7).
func TestSuite2OpenPolicy(t *testing.T) {
	signed := seal2(t, testHeader(KindMeta), []byte("x"), true)
	unsigned := seal2(t, testHeader(KindMail), []byte("x"), false)
	s1 := seal(t, testHeader(KindMeta), []byte("x"), true)
	key := testRecipientKey2(t)
	edResolve := func(SignerRef) (ed25519.PublicKey, error) {
		return ingestKey2(t).Ed25519.Public().(ed25519.PublicKey), nil
	}
	hybridOf := func(k *keys.HybridPrivateKey) func(SignerRef) (*keys.HybridPublicKey, error) {
		return func(SignerRef) (*keys.HybridPublicKey, error) { return k.Public(), nil }
	}
	both := key
	both.PrivateKey = contentKey(t)
	cases := []struct {
		name string
		data []byte
		opts OpenOptions
		err  []error
	}{
		{"suite 2 file, suite 1 expected", signed, OpenOptions{ExpectedSuite: Suite1, Key: testRecipientKey(t), ResolveSigner: resolveIngest}, []error{ErrSuite}},
		{"suite 2 file, suite 1 expected, hybrid key", signed, OpenOptions{ExpectedSuite: Suite1, Key: key, ResolveHybridSigner: resolveIngest2(t)}, []error{ErrSuite}},
		{"suite 1 file, suite 2 expected", s1, OpenOptions{ExpectedSuite: Suite2, Key: key, ResolveHybridSigner: resolveIngest2(t)}, []error{ErrSuite}},
		{"suite 3 expected", signed, OpenOptions{ExpectedSuite: 3, Key: key, ResolveHybridSigner: resolveIngest2(t)}, []error{ErrSuite}},
		{"suite 2 signed, only the Ed25519 resolver", signed, OpenOptions{ExpectedSuite: Suite2, Key: key, ResolveSigner: edResolve}, []error{ErrSignaturePolicy}},
		{"suite 2 signed, no resolver", signed, OpenOptions{ExpectedSuite: Suite2, Key: key, AllowUnsigned: true}, []error{ErrSignaturePolicy}},
		{"suite 1 signed, only the hybrid resolver", s1, OpenOptions{ExpectedSuite: Suite1, Key: testRecipientKey(t), ResolveHybridSigner: resolveIngest2(t)}, []error{ErrSignaturePolicy}},
		{"hybrid resolver rejects", signed, OpenOptions{ExpectedSuite: Suite2, Key: key, ResolveHybridSigner: func(SignerRef) (*keys.HybridPublicKey, error) { return nil, errors.New("no") }}, []error{ErrSigner}},
		{"hybrid resolver returns nil", signed, OpenOptions{ExpectedSuite: Suite2, Key: key, ResolveHybridSigner: func(SignerRef) (*keys.HybridPublicKey, error) { return nil, nil }}, []error{ErrSignature}},
		{"hybrid resolver returns another key", signed, OpenOptions{ExpectedSuite: Suite2, Key: key, ResolveHybridSigner: hybridOf(hybridSigner(t, "other"))}, []error{ErrSignature}},
		{"hybrid resolver, other ML-DSA part", signed, OpenOptions{ExpectedSuite: Suite2, Key: key, ResolveHybridSigner: hybridOf(&keys.HybridPrivateKey{Ed25519: ingestKey2(t).Ed25519, MLDSA: hybridSigner(t, "other").MLDSA})}, []error{ErrSignature}},
		{"hybrid resolver, other Ed25519 part", signed, OpenOptions{ExpectedSuite: Suite2, Key: key, ResolveHybridSigner: hybridOf(&keys.HybridPrivateKey{Ed25519: edKey("other"), MLDSA: ingestKey2(t).MLDSA})}, []error{ErrSignature}},
		{"hybrid resolver, key without ML-DSA part", signed, OpenOptions{ExpectedSuite: Suite2, Key: key, ResolveHybridSigner: func(SignerRef) (*keys.HybridPublicKey, error) {
			return &keys.HybridPublicKey{Ed25519: ingestKey2(t).Ed25519.Public().(ed25519.PublicKey)}, nil
		}}, []error{ErrSignature}},
		{"extra mismatch", signed, OpenOptions{ExpectedSuite: Suite2, Key: key, ResolveHybridSigner: resolveIngest2(t), Extra: []byte("e")}, []error{ErrSignature}},
		{"unsigned not allowed", unsigned, OpenOptions{ExpectedSuite: Suite2, Key: key}, []error{ErrUnsigned}},
		// Rule 2 at the key: the key has the form of the suite.
		{"suite 2 file, X25519 key", unsigned, OpenOptions{ExpectedSuite: Suite2, Key: testRecipientKey(t), AllowUnsigned: true}, []error{ErrNoRecipient, ErrSuite}},
		{"suite 2 file, key with both forms", unsigned, OpenOptions{ExpectedSuite: Suite2, Key: both, AllowUnsigned: true}, []error{ErrNoRecipient, ErrSuite}},
		{"suite 1 file, hybrid key", seal(t, testHeader(KindMail), []byte("x"), false), OpenOptions{ExpectedSuite: Suite1, Key: key, AllowUnsigned: true}, []error{ErrNoRecipient, ErrSuite}},
		{"suite 1 file, key with both forms", seal(t, testHeader(KindMail), []byte("x"), false), OpenOptions{ExpectedSuite: Suite1, Key: both, AllowUnsigned: true}, []error{ErrNoRecipient, ErrSuite}},
		{"suite 2 file, DHKEM key in the hybrid field", unsigned, OpenOptions{ExpectedSuite: Suite2, AllowUnsigned: true, Key: RecipientKey{Type: key.Type, ID: key.ID, Gen: 1, HybridPrivateKey: func() hpke.PrivateKey {
			k, _ := hpke.NewDHKEMPrivateKey(contentKey(t))
			return k
		}()}}, []error{ErrNoRecipient}},
		{"no key", unsigned, OpenOptions{ExpectedSuite: Suite2, AllowUnsigned: true}, []error{ErrNoRecipient}},
		{"wrong recipient gen", unsigned, OpenOptions{ExpectedSuite: Suite2, AllowUnsigned: true, Key: RecipientKey{Type: key.Type, ID: key.ID, Gen: 2, HybridPrivateKey: key.HybridPrivateKey}}, []error{ErrNoRecipient}},
		{"wrong private key", unsigned, OpenOptions{ExpectedSuite: Suite2, AllowUnsigned: true, Key: RecipientKey{Type: key.Type, ID: key.ID, Gen: 1, HybridPrivateKey: hybridKEMKey(t, "other")}}, []error{ErrUnwrap}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { expectFail(t, tc.data, tc.opts, tc.err...) })
	}
	// Sanity: the right options open both.
	if _, _, err := Open(signed, openOpts2(t, true)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(unsigned, openOpts2(t, false)); err != nil {
		t.Fatal(err)
	}
	// A resolver of the other form is never called.
	called := false
	o := openOpts2(t, true)
	o.ResolveSigner = func(SignerRef) (ed25519.PublicKey, error) { called = true; return nil, errors.New("no") }
	if _, _, err := Open(signed, o); err != nil || called {
		t.Fatalf("suite 2 with both resolvers: %v, Ed25519 resolver called %v", err, called)
	}
	o1 := openOpts(t, true)
	o1.ResolveHybridSigner = func(SignerRef) (*keys.HybridPublicKey, error) { called = true; return nil, errors.New("no") }
	if _, _, err := Open(s1, o1); err != nil || called {
		t.Fatalf("suite 1 with both resolvers: %v, hybrid resolver called %v", err, called)
	}
}

// TestVerifySignatureRejectsSuite2 is the rest point P2 (review 50e-1
// H2): File.VerifySignature sees the suite and rejects suite 2
// explicitly, even with the Ed25519 part of the right signer; the hybrid
// signature is checked only by VerifyHybridSignature, which in turn
// rejects suite 1.
func TestVerifySignatureRejectsSuite2(t *testing.T) {
	f2, err := Parse(seal2(t, testHeader(KindMeta), []byte("x"), true))
	if err != nil {
		t.Fatal(err)
	}
	edPub := ingestKey2(t).Ed25519.Public().(ed25519.PublicKey)
	if err := f2.VerifySignature(edPub, nil); !errors.Is(err, ErrSuite) {
		t.Fatalf("VerifySignature on suite 2: %v", err)
	}
	fu, _ := Parse(seal2(t, testHeader(KindMail), nil, false))
	if err := fu.VerifySignature(edPub, nil); !errors.Is(err, ErrSuite) {
		t.Fatalf("VerifySignature on unsigned suite 2: %v", err)
	}
	if err := fu.VerifyHybridSignature(ingestKey2(t).Public(), nil); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("VerifyHybridSignature on unsigned suite 2: %v", err)
	}
	if err := f2.VerifyHybridSignature(ingestKey2(t).Public(), nil); err != nil {
		t.Fatal(err)
	}
	f1, _ := Parse(seal(t, testHeader(KindMeta), []byte("x"), true))
	if err := f1.VerifyHybridSignature(ingestKey2(t).Public(), nil); !errors.Is(err, ErrSuite) {
		t.Fatalf("VerifyHybridSignature on suite 1: %v", err)
	}
	if err := f1.VerifySignature(ingestKey.Public().(ed25519.PublicKey), nil); err != nil {
		t.Fatal(err)
	}
	// Decrypt with a key of suite 1 is the other old function that sees
	// the suite.
	if _, err := f2.Decrypt(testRecipientKey(t)); !errors.Is(err, ErrSuite) {
		t.Fatalf("Decrypt of suite 2 with an X25519 key: %v", err)
	}
}

// TestHybridEd25519PartIsNoOldSignature: the Ed25519 part of a hybrid
// signature, over the same signed structure and under the same Ed25519
// key, is no valid signature of suite 1 (M' differs in its eleventh
// byte, 3.7), also when it is repacked into a 64-byte trailer.
func TestHybridEd25519PartIsNoOldSignature(t *testing.T) {
	hk := ingestKey2(t)
	// A suite 1 file signed by the Ed25519 part of the hybrid signer.
	opts := &SealOptions{Rand: fixedRand(5), Signer: &Signer{Type: SignerIngest, ID: id16("ingest"), Gen: 1, Key: hk.Ed25519}}
	data, err := Seal(testHeader(KindMeta), []Recipient{testRecipient(t)}, []byte("x"), opts)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := Parse(data)
	signed, err := f.signedBytes(f.Trailer.Signer, nil)
	if err != nil {
		t.Fatal(err)
	}
	hsig, err := keys.SignHybrid(hk, KindMeta.String(), signed)
	if err != nil {
		t.Fatal(err)
	}
	forged := replaceTrailer(t, data, f, hsig[:ed25519.SignatureSize])
	ff, err := Parse(forged)
	if err != nil {
		t.Fatalf("the repacked trailer is structurally valid: %v", err)
	}
	if err := ff.VerifySignature(hk.Ed25519.Public().(ed25519.PublicKey), nil); !errors.Is(err, ErrSignature) {
		t.Fatalf("Ed25519 part accepted as a suite 1 signature: %v", err)
	}
	o := openOpts(t, true)
	o.ResolveSigner = func(SignerRef) (ed25519.PublicKey, error) { return hk.Ed25519.Public().(ed25519.PublicKey), nil }
	expectFail(t, forged, o, ErrSignature)
	// Sanity: the original suite 1 signature of this key opens.
	if _, _, err := Open(data, o); err != nil {
		t.Fatal(err)
	}
	// The other direction: an Ed25519 signature of the old form,
	// completed by a valid ML-DSA part, is no hybrid signature.
	f2, _ := Parse(seal2(t, testHeader(KindMeta), []byte("x"), true))
	s2, _ := f2.signedBytes(f2.Trailer.Signer, nil)
	old, err := keys.Sign(hk.Ed25519, KindMeta.String(), s2)
	if err != nil {
		t.Fatal(err)
	}
	mixed := append(append([]byte(nil), old...), f2.Trailer.Signature[ed25519.SignatureSize:]...)
	expectFail(t, replaceTrailer(t, f2.raw, f2, mixed), openOpts2(t, true), ErrSignature)
}

// TestSuite2SignatureParts: both parts must hold, in their order, over
// the signed structure of this file; no part suffices alone.
func TestSuite2SignatureParts(t *testing.T) {
	data := seal2(t, testHeader(KindMeta), pattern(10), true)
	f, _ := Parse(data)
	sig := f.Trailer.Signature
	ed, ml := sig[:ed25519.SignatureSize], sig[ed25519.SignatureSize:]
	other, _ := Parse(seal2(t, testHeader(KindMeta), pattern(11), true))
	oed, oml := other.Trailer.Signature[:ed25519.SignatureSize], other.Trailer.Signature[ed25519.SignatureSize:]
	cat := func(a, b []byte) []byte { return append(append([]byte(nil), a...), b...) }
	flip := func(b []byte, i int) []byte { c := append([]byte(nil), b...); c[i] ^= 1; return c }
	cases := map[string][]byte{
		"swapped parts":                  cat(ml, ed),
		"Ed25519 part of another file":   cat(oed, ml),
		"ML-DSA part of another file":    cat(ed, oml),
		"Ed25519 part flipped":           cat(flip(ed, 3), ml),
		"ML-DSA part flipped":            cat(ed, flip(ml, 100)),
		"ML-DSA part flipped at the end": cat(ed, flip(ml, len(ml)-1)),
		"Ed25519 part zero":              cat(make([]byte, 64), ml),
		"ML-DSA part zero":               cat(ed, make([]byte, len(ml))),
	}
	for name, s := range cases {
		t.Run(name, func(t *testing.T) {
			if len(s) != keys.HybridSignatureSize {
				t.Fatalf("length %d", len(s))
			}
			expectFail(t, replaceTrailer(t, data, f, s), openOpts2(t, true), ErrSignature)
		})
	}
	// The hybrid signature is deterministic: signing the signed
	// structure again gives the bytes of the trailer.
	signed, _ := f.signedBytes(f.Trailer.Signer, nil)
	again, err := keys.SignHybrid(ingestKey2(t), KindMeta.String(), signed)
	if err != nil || !bytes.Equal(again, sig) {
		t.Fatal("hybrid trailer signature is not deterministic")
	}
	// A hybrid signature under the domain of another kind fails.
	wrongDomain, _ := keys.SignHybrid(ingestKey2(t), KindWrap.String(), signed)
	expectFail(t, replaceTrailer(t, data, f, wrongDomain), openOpts2(t, true), ErrSignature)
	// The signer fields are signed in suite 2, too.
	for name, mod := range map[string]func(*Trailer){
		"signer id":   func(tr *Trailer) { tr.Signer.ID[0] ^= 1 },
		"signer gen":  func(tr *Trailer) { tr.Signer.Gen = 2 },
		"signer type": func(tr *Trailer) { tr.Signer.Type = SignerUser },
	} {
		tr := *f.Trailer
		mod(&tr)
		tb, _ := tr.encode()
		forged := append(append([]byte(nil), data[:f.trailerOffset]...), element(ElemTrailer, tb)...)
		o := openOpts2(t, true)
		o.ResolveHybridSigner = func(SignerRef) (*keys.HybridPublicKey, error) { return ingestKey2(t).Public(), nil }
		t.Run(name, func(t *testing.T) { expectFail(t, forged, o, ErrSignature) })
	}
}

// countingReader counts the bytes read from it.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// TestSuite2WriterRejects: NewWriter checks that every recipient and the
// signer have the form of the suite and fails before any randomness is
// read or any byte is written.
func TestSuite2WriterRejects(t *testing.T) {
	r1, r2 := testRecipient(t), testRecipient2(t)
	rBoth := r2
	rBoth.PublicKey = contentKey(t).PublicKey()
	dhkem, err := hpke.NewDHKEMPublicKey(contentKey(t).PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	rDHKEM := Recipient{Type: RecipientEpochContent, ID: epochID, Gen: 1, HybridPublicKey: dhkem}
	p256, err := hpke.MLKEM768P256().NewPrivateKey(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	rP256 := Recipient{Type: RecipientEpochContent, ID: epochID, Gen: 1, HybridPublicKey: p256.PublicKey()}
	rNone := Recipient{Type: RecipientEpochContent, ID: epochID, Gen: 1}
	s1, s2 := testSigner(), testSigner2(t)
	ml44, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	s44 := *s2
	s44.MLDSA = ml44
	sShort := *s2
	sShort.Key = sShort.Key[:10]
	cases := []struct {
		name   string
		suite  Suite
		recs   []Recipient
		signer *Signer
		err    []error
	}{
		{"suite 2 with X25519 recipient", Suite2, []Recipient{r1}, nil, []error{ErrRecipients, ErrSuite}},
		{"suite 2 with X25519 and hybrid recipient", Suite2, []Recipient{r2, {Type: RecipientUserUnwrap, ID: epochID, Gen: 1, PublicKey: r1.PublicKey}}, nil, []error{ErrRecipients, ErrSuite}},
		{"suite 2 with recipient of both forms", Suite2, []Recipient{rBoth}, nil, []error{ErrRecipients, ErrSuite}},
		{"suite 1 with hybrid recipient", Suite1, []Recipient{r2}, nil, []error{ErrRecipients, ErrSuite}},
		{"zero suite with hybrid recipient", 0, []Recipient{r2}, nil, []error{ErrRecipients, ErrSuite}},
		{"suite 1 with recipient of both forms", Suite1, []Recipient{rBoth}, nil, []error{ErrRecipients, ErrSuite}},
		{"suite 2 with DHKEM key in the hybrid field", Suite2, []Recipient{rDHKEM}, nil, []error{ErrRecipients}},
		{"suite 2 with MLKEM768-P256 key", Suite2, []Recipient{rP256}, nil, []error{ErrRecipients}},
		{"suite 2 without key", Suite2, []Recipient{rNone}, nil, []error{ErrRecipients}},
		{"suite 2 with Ed25519 signer", Suite2, []Recipient{r2}, s1, []error{ErrSigner, ErrSuite}},
		{"suite 1 with hybrid signer", Suite1, []Recipient{r1}, s2, []error{ErrSigner, ErrSuite}},
		{"zero suite with hybrid signer", 0, []Recipient{r1}, s2, []error{ErrSigner, ErrSuite}},
		{"suite 2 with ML-DSA-44 signer", Suite2, []Recipient{r2}, &s44, []error{ErrSigner}},
		{"suite 2 with short Ed25519 key", Suite2, []Recipient{r2}, &sShort, []error{ErrSigner}},
		{"suite 3", 3, []Recipient{r1}, nil, []error{ErrSuite}},
		{"suite 255", 255, []Recipient{r2}, nil, []error{ErrSuite}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			rnd := &countingReader{r: fixedRand(1)}
			w, err := NewWriter(&out, testHeader(KindMeta), tc.recs, &SealOptions{Suite: tc.suite, Rand: rnd, Signer: tc.signer})
			if err == nil || w != nil {
				t.Fatal("accepted")
			}
			for _, e := range tc.err {
				if !errors.Is(err, e) {
					t.Fatalf("expected %v, got %v", e, err)
				}
			}
			if out.Len() != 0 || rnd.n != 0 {
				t.Fatalf("%d bytes written, %d bytes of randomness read before the error", out.Len(), rnd.n)
			}
			if _, err := Seal(testHeader(KindMeta), tc.recs, nil, &SealOptions{Suite: tc.suite, Signer: tc.signer}); err == nil {
				t.Fatal("Seal accepted")
			}
		})
	}
	// The zero value of Suite is suite 1: Seal(…, nil) is unchanged.
	data, err := Seal(testHeader(KindMail), []Recipient{r1}, []byte("x"), nil)
	if err != nil || data[5] != byte(Suite1) {
		t.Fatalf("zero options: %v", err)
	}
	data, err = Seal(testHeader(KindMail), []Recipient{r1}, []byte("x"), &SealOptions{})
	if err != nil || data[5] != byte(Suite1) {
		t.Fatalf("zero suite: %v", err)
	}
}

// TestSuite2Streaming: the streaming writer of suite 2 gives the same
// header and blocks as Seal with the same randomness, and the trailer is
// the same deterministic signature over the bytes before it.
func TestSuite2Streaming(t *testing.T) {
	pt := pattern(ChunkSize + 100)
	sealed := seal2(t, testHeader(KindMeta), pt, true)
	var out bytes.Buffer
	w, err := NewWriter(&out, testHeader(KindMeta), []Recipient{testRecipient2(t)}, &SealOptions{Suite: Suite2, Rand: fixedRand(2), Signer: testSigner2(t)})
	if err != nil {
		t.Fatal(err)
	}
	for _, chunk := range [][]byte{pt[:7], pt[7:ChunkSize], pt[ChunkSize:]} {
		if _, err := w.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	a, _ := Parse(sealed)
	b, _ := Parse(out.Bytes())
	if !bytes.Equal(a.headerBytes, b.headerBytes) || len(a.blocks) != len(b.blocks) {
		t.Fatal("header or block count differs")
	}
	for i := range a.blocks {
		if !bytes.Equal(a.blocks[i], b.blocks[i]) {
			t.Fatalf("block %d differs", i)
		}
	}
	if got := mustOpenWith(t, out.Bytes(), openOpts2(t, true)); !bytes.Equal(got, pt) {
		t.Fatal("plaintext differs")
	}
	// Blocks of suite 2 differ from those of suite 1 with the same
	// randomness: the associated data contains the preamble (3.3).
	s1, _ := Parse(func() []byte {
		d, err := Seal(testHeader(KindMeta), []Recipient{testRecipient(t)}, pt, &SealOptions{Rand: fixedRand(2), Signer: testSigner()})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}())
	if !bytes.Equal(s1.headerBytes, a.headerBytes) || bytes.Equal(s1.blocks[0], a.blocks[0]) {
		t.Fatal("blocks are not bound to the suite")
	}
}

func mustOpenWith(t testing.TB, data []byte, opts OpenOptions) []byte {
	t.Helper()
	_, pt, err := Open(data, opts)
	if err != nil {
		t.Fatal(err)
	}
	return pt
}

// TestSuite2Unwrap: encapsulations that HPKE rejects reject the file:
// an X25519 part of small order, a changed ML-KEM ciphertext, a changed
// wrapped key, and a file whose suite byte and lengths are rewritten
// consistently (the preamble is in the associated data).
func TestSuite2Unwrap(t *testing.T) {
	data := seal2(t, testHeader(KindMail), []byte("secret"), false)
	p := split(t, data)
	f, _ := Parse(data)
	e := f.Recipients[0]
	withEntry := func(mod func(e *RecipientEntry)) []byte {
		e2 := e
		e2.Enc = append([]byte(nil), e.Enc...)
		e2.WrappedKey = append([]byte(nil), e.WrappedKey...)
		mod(&e2)
		return p.with(func(p *parts) { p.recipients = rawRecipients(t, e2) }).build()
	}
	lowOrder := [][]byte{
		make([]byte, 32),
		append([]byte{1}, make([]byte, 31)...),
		unhex(t, "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
		unhex(t, "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
	}
	opts := openOpts2(t, false)
	for i, lo := range lowOrder {
		d := withEntry(func(e *RecipientEntry) { copy(e.Enc[encSizeSuite2-32:], lo) })
		t.Run("low order X25519 part "+string(rune('0'+i)), func(t *testing.T) { expectFail(t, d, opts, ErrUnwrap) })
	}
	for _, pos := range []int{0, 500, 1087, 1088, 1119} {
		d := withEntry(func(e *RecipientEntry) { e.Enc[pos] ^= 1 })
		expectFail(t, d, opts, ErrUnwrap)
	}
	expectFail(t, withEntry(func(e *RecipientEntry) { e.WrappedKey[0] ^= 1 }), opts, ErrUnwrap)
	// The header is in the associated data of the wrapping.
	h := append([]byte(nil), p.header...)
	h[len(h)-1] ^= 1
	expectFail(t, p.with(func(p *parts) { p.header = h }).build(), opts, ErrUnwrap)
	// Decrypt checks the length of enc again: the entries of a File are
	// exported and may have been changed after Parse.
	fm, _ := Parse(data)
	fm.Recipients[0].Enc = fm.Recipients[0].Enc[:encSize]
	if _, err := fm.Decrypt(testRecipientKey2(t)); !errors.Is(err, ErrRecipients) {
		t.Fatalf("enc of suite 1 in a parsed file of suite 2: %v", err)
	}
}

// TestSuite2BitFlip: every single-bit change of a signed file of suite
// 2 is rejected, and of an unsigned one too (one recipient). Positions
// are sampled in the middle of large parts.
func TestSuite2BitFlip(t *testing.T) {
	for _, signed := range []bool{true, false} {
		kind := KindMail
		if signed {
			kind = KindMeta
		}
		data := seal2(t, testHeader(kind), pattern(17), signed)
		opts := openOpts2(t, signed)
		flipEvery(t, data, 97, func(pos int, m []byte) {
			if f, got, err := Open(m, opts); err == nil || f != nil || got != nil {
				t.Fatalf("signed %v: bit flip at byte %d accepted", signed, pos)
			}
		})
	}
}

// TestHybridKeyNotWiped (PQ-ENTWURF 2.3, D04 addendum): Bytes of a
// private key of the hybrid KEM is its internal seed. envelope neither
// encodes nor overwrites it: after opening twice the key still has its
// seed and still matches its public key. envelope encodes no private
// key, so the test "encode twice" of 2.3 has no subject here beyond
// this.
func TestHybridKeyNotWiped(t *testing.T) {
	seed := sha256.Sum256([]byte("envelope test mlkem768x25519 epoch content"))
	key := testRecipientKey2(t)
	pub := key.HybridPrivateKey.PublicKey().Bytes()
	signed := seal2(t, testHeader(KindMeta), []byte("x"), true)
	for i := 0; i < 2; i++ {
		if got := mustOpenWith(t, signed, OpenOptions{ExpectedSuite: Suite2, Key: key, ResolveHybridSigner: resolveIngest2(t)}); string(got) != "x" {
			t.Fatal("plaintext")
		}
		b, err := key.HybridPrivateKey.Bytes()
		if err != nil || !bytes.Equal(b, seed[:]) {
			t.Fatalf("open %d: the seed of the key changed", i)
		}
		if !bytes.Equal(key.HybridPrivateKey.PublicKey().Bytes(), pub) {
			t.Fatal("public key changed")
		}
	}
	// A failed open leaves the key intact as well.
	bad := append([]byte(nil), signed...)
	bad[len(bad)-1] ^= 1
	expectFail(t, bad, OpenOptions{ExpectedSuite: Suite2, Key: key, ResolveHybridSigner: resolveIngest2(t)}, ErrSignature)
	if b, _ := key.HybridPrivateKey.Bytes(); !bytes.Equal(b, seed[:]) {
		t.Fatal("the seed changed after a failed open")
	}
	// The signer's keys are unchanged by sealing.
	s := testSigner2(t)
	edBefore := append([]byte(nil), s.Key...)
	mlBefore := s.MLDSA.Bytes()
	for i := 0; i < 2; i++ {
		if _, err := Seal(testHeader(KindMeta), []Recipient{testRecipient2(t)}, nil, &SealOptions{Suite: Suite2, Signer: s}); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(s.Key, edBefore) || !bytes.Equal(s.MLDSA.Bytes(), mlBefore) {
		t.Fatal("sealing changed the signer's keys")
	}
}

// TestSuite2MultipleRecipients: each hybrid recipient opens only its own
// entry, and the info binds type, id and gen as in suite 1.
func TestSuite2MultipleRecipients(t *testing.T) {
	a, b := hybridKEMKey(t, "a"), hybridKEMKey(t, "b")
	recs := []Recipient{
		{Type: RecipientEpochContent, ID: id16("x"), Gen: 1, HybridPublicKey: a.PublicKey()},
		{Type: RecipientRecovery, ID: id16("y"), Gen: 1, HybridPublicKey: b.PublicKey()},
	}
	data, err := Seal(testHeader(KindMail), recs, []byte("both"), &SealOptions{Suite: Suite2})
	if err != nil {
		t.Fatal(err)
	}
	f, _ := Parse(data)
	for _, k := range []RecipientKey{
		{Type: RecipientEpochContent, ID: id16("x"), Gen: 1, HybridPrivateKey: a},
		{Type: RecipientRecovery, ID: id16("y"), Gen: 1, HybridPrivateKey: b},
	} {
		if pt, err := f.Decrypt(k); err != nil || string(pt) != "both" {
			t.Fatalf("%v: %v", k.Type, err)
		}
	}
	// Swapped keys: the entry is found, but HPKE fails.
	if _, err := f.Decrypt(RecipientKey{Type: RecipientEpochContent, ID: id16("x"), Gen: 1, HybridPrivateKey: b}); !errors.Is(err, ErrUnwrap) {
		t.Fatalf("swapped key: %v", err)
	}
	// Entries swapped in their metadata: info binds them.
	p := split(t, data)
	e0, e1 := f.Recipients[0], f.Recipients[1]
	e0.Type, e1.Type = e1.Type, e0.Type
	e0.ID, e1.ID = e1.ID, e0.ID
	swapped := p.with(func(p *parts) { p.recipients = rawRecipients(t, e0, e1) }).build()
	fs, err := Parse(swapped)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Decrypt(RecipientKey{Type: RecipientRecovery, ID: id16("y"), Gen: 1, HybridPrivateKey: a}); !errors.Is(err, ErrUnwrap) {
		t.Fatalf("relabelled entry: %v", err)
	}
}

// TestSuite2Transition: suite 1 to 2 and 2 to 2 are allowed, 2 to 1 is
// not (3.5 rule 3); the behaviour for suite 1 is unchanged.
func TestSuite2Transition(t *testing.T) {
	for _, c := range []struct {
		prev, next Suite
		ok         bool
	}{{Suite1, Suite2, true}, {Suite2, Suite2, true}, {Suite2, Suite1, false}, {Suite2, 0, false}, {0, Suite2, false},
		// Task 59: unknown suites are rejected in both places, also
		// "upwards" (3.5 rule 1).
		{Suite1, Suite1, true}, {Suite1, 3, false}, {3, Suite1, false}, {Suite2, 3, false}, {3, 3, false},
		{3, Suite2, false}, {Suite1, 255, false}, {255, 255, false}, {0, 0, false}, {Suite1, 0, false}} {
		err := CheckSuiteTransition(c.prev, c.next)
		if (err == nil) != c.ok || (err != nil && !errors.Is(err, ErrSuite)) {
			t.Fatalf("%d -> %d: %v", c.prev, c.next, err)
		}
	}
}

// TestSuite2Schemas: one schema per type string for both suites (3.8):
// enc and sig are variable with the largest length as maximum, and the
// encoding of suite 1 is unchanged by it.
func TestSuite2Schemas(t *testing.T) {
	f4 := RecipientSchema.Fields
	var enc, sig rec.Field
	for _, f := range f4 {
		if f.Num == 4 {
			enc = f
		}
	}
	for _, f := range TrailerSchema.Fields {
		if f.Num == 4 {
			sig = f
		}
	}
	if enc.Size != 0 || enc.MaxLen != 1120 || !enc.Required || sig.Size != 0 || sig.MaxLen != 3373 || !sig.Required {
		t.Fatalf("enc %+v, sig %+v", enc, sig)
	}
	if RecipientSchema.Type != "gomail/v1/rec/recipient" || TrailerSchema.Type != "gomail/v1/rec/trailer" || RecipientsSchema.Type != "gomail/v1/rec/recipients" {
		t.Fatal("type strings")
	}
	// The suite 1 vectors still parse and re-encode to the same bytes
	// (TestVectors); here a fresh suite 1 entry encodes as before: 150
	// bytes (PQ-ENTWURF 2.1).
	f, _ := Parse(seal(t, testHeader(KindMail), []byte("x"), false))
	r := f.recipientRanges()[0]
	if r[1]-r[0] != 150 {
		t.Fatalf("suite 1 entry of %d bytes", r[1]-r[0])
	}
	if n := binary.BigEndian.Uint32(f.raw[r[0]-4:]); n != 150 {
		t.Fatalf("length prefix %d", n)
	}
}

var _ = ecdh.X25519

// TestSuite2RecipientPublicKeys (3.2): public keys of the wrong length
// and invalid ML-KEM keys cannot be built as hpke.PublicKey, and a
// recipient key with an X25519 part of small order makes the wrapping
// fail; nothing is returned.
func TestSuite2RecipientPublicKeys(t *testing.T) {
	kem := hpke.MLKEM768X25519()
	good := contentKey2(t).PublicKey().Bytes()
	if len(good) != keys.HybridKEMPublicKeySize {
		t.Fatalf("public key of %d bytes", len(good))
	}
	for _, n := range []int{0, 32, 1184, 1215, 1217} {
		b := make([]byte, n)
		copy(b, good)
		if _, err := kem.NewPublicKey(b); err == nil {
			t.Fatalf("public key of %d bytes accepted", n)
		}
	}
	// An ML-KEM encapsulation key with a coefficient out of range (all
	// bits set) is not a valid key.
	bad := append(bytes.Repeat([]byte{0xff}, 1184), good[1184:]...)
	if _, err := kem.NewPublicKey(bad); err == nil {
		t.Fatal("invalid ML-KEM key accepted")
	}
	tried := 0
	for i, lo := range [][]byte{make([]byte, 32), append([]byte{1}, make([]byte, 31)...)} {
		b := append(append([]byte(nil), good[:1184]...), lo...)
		pk, err := kem.NewPublicKey(b)
		if err != nil {
			continue // rejected already
		}
		tried++
		r := Recipient{Type: RecipientEpochContent, ID: epochID, Gen: 1, HybridPublicKey: pk}
		var out bytes.Buffer
		w, err := NewWriter(&out, testHeader(KindMail), []Recipient{r}, &SealOptions{Suite: Suite2})
		if !errors.Is(err, ErrWrap) || w != nil || out.Len() != 0 {
			t.Fatalf("low order X25519 part %d: %v, %d bytes written", i, err, out.Len())
		}
	}
	if tried == 0 {
		t.Fatal("no low order key reached the writer")
	}
}
