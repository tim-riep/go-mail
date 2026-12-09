package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/tim-riep/go-mail/internal/envelope"
	"github.com/tim-riep/go-mail/internal/keys"
)

// Suite 2 (specification 1.5). writeSuite2 writes, into new files only:
//
//   - testdata/suite2/*.gml and testdata/suite2/vectors.json: the same
//     cases as suite 1 (five sizes, unsigned kind mail and signed kind
//     meta), with an MLKEM768-X25519 recipient and a hybrid signer
//     (Ed25519 and ML-DSA-65). The hybrid signature is deterministic
//     (keys.SignHybrid), so it follows from the bytes before the
//     trailer; those contain the encapsulation, which crypto/hpke draws
//     from its own randomness, as in suite 1. A file is kept byte for
//     byte while it still opens and its deterministic parts equal a
//     fresh seal, exactly as the suite 1 files.
//   - testdata/hpke/gomail_mlkem768x25519_hkdfsha256_aes256gcm_base.json:
//     the own fixed HPKE vector of (KEM 0x647a, HKDF-SHA256,
//     AES-256-GCM), for which no published vector exists (PQ-Q3). It is
//     written once and kept while it still opens, so that every change of
//     the toolchain decrypts the same bytes (PQ-Q4).
//   - testdata/fuzz/FuzzParseAndOpen/suite2-*: corpus entries of suite 2
//     for the existing fuzz target, taken from the files above.
//
// No existing file is touched.

type suite2Vectors struct {
	Comment         string       `json:"comment"`
	Suite           uint8        `json:"suite"`
	RecipientSeed   string       `json:"recipient_seed"`
	RecipientPub    string       `json:"recipient_pub"`
	RecipientID     string       `json:"recipient_id"`
	RecipientGen    uint32       `json:"recipient_gen"`
	SignerSeed      string       `json:"signer_seed"`
	SignerMLDSASeed string       `json:"signer_mldsa_seed"`
	SignerMLDSAPub  string       `json:"signer_mldsa_pub"`
	SignerID        string       `json:"signer_id"`
	SignerGen       uint32       `json:"signer_gen"`
	Files           []fileVector `json:"files"`
}

func writeSuite2(out string) {
	dir := filepath.Join(out, "suite2")
	check(os.MkdirAll(dir, 0o755))

	recipientSeed := sha256.Sum256([]byte("envelope vector suite2 recipient key"))
	priv, err := hpke.MLKEM768X25519().NewPrivateKey(recipientSeed[:])
	check(err)
	signerSeed := sha256.Sum256([]byte("envelope vector suite2 signer key"))
	signerMLDSASeed := sha256.Sum256([]byte("envelope vector suite2 signer mldsa key"))
	mlKey, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), signerMLDSASeed[:])
	check(err)
	signer := &keys.HybridPrivateKey{Ed25519: ed25519.NewKeyFromSeed(signerSeed[:]), MLDSA: mlKey}
	signerPub := signer.Public()
	if signerPub == nil {
		check(fmt.Errorf("invalid hybrid signer"))
	}

	var v suite2Vectors
	v.Comment = "Suite 2: complete .gml files with fixed keys and fixed randomness (nonce prefix, then file key), the same cases as ../vectors.json. The recipient is MLKEM768-X25519 (HPKE KEM 0x647a), created with hpke.MLKEM768X25519().NewPrivateKey(recipient_seed); recipient_pub is its public key. The signer is hybrid: Ed25519 from signer_seed, ML-DSA-65 from signer_mldsa_seed (mldsa.NewPrivateKey), signing with keys.SignHybrid (deterministic). Plaintext is pattern(size) as for suite 1. Recipient entries are not reproducible because crypto/hpke draws its encapsulation randomness itself; the hybrid signature is deterministic over the bytes before the trailer."
	v.Suite = uint8(envelope.Suite2)
	v.RecipientSeed = hex.EncodeToString(recipientSeed[:])
	v.RecipientPub = hex.EncodeToString(priv.PublicKey().Bytes())
	epochID := id16("epoch")
	v.RecipientID = hex.EncodeToString(epochID[:])
	v.RecipientGen = 1
	v.SignerSeed = hex.EncodeToString(signerSeed[:])
	v.SignerMLDSASeed = hex.EncodeToString(signerMLDSASeed[:])
	v.SignerMLDSAPub = hex.EncodeToString(signerPub.MLDSA.Bytes())
	signerID := id16("ingest")
	v.SignerID = hex.EncodeToString(signerID[:])
	v.SignerGen = 1

	sizes := []struct {
		name    string
		size    int
		version uint32
	}{
		{"empty", 0, 1},
		{"one-byte", 1, 2},
		{"one-block", envelope.ChunkSize, 3},
		{"two-blocks", 2 * envelope.ChunkSize, 0x01020304},
		{"two-blocks-plus-one", 2*envelope.ChunkSize + 1, 0xffffffff},
	}
	recipientKey := envelope.RecipientKey{Type: envelope.RecipientEpochContent, ID: epochID, Gen: 1, HybridPrivateKey: priv}
	resolve := func(ref envelope.SignerRef) (*keys.HybridPublicKey, error) {
		if ref.Type == envelope.SignerIngest && ref.ID == signerID && ref.Gen == 1 {
			return signerPub, nil
		}
		return nil, fmt.Errorf("unknown signer")
	}
	files := map[string][]byte{}
	for i, s := range sizes {
		for _, signed := range []bool{false, true} {
			name := s.name
			kind := envelope.KindMail
			var version uint32
			if signed {
				name += "-signed"
				kind = envelope.KindMeta
				version = s.version
			}
			// Other randomness than suite 1 (xor 0x40): no file key and
			// nonce prefix of the vectors is used twice.
			random := make([]byte, 7+32)
			for j := range random {
				random[j] = byte(i*37+j*11+3) ^ 0x40
				if signed {
					random[j] ^= 0x80
				}
			}
			hdr := envelope.Header{Kind: kind, MailboxID: id16("mailbox"), Epoch: 12, FileID: id16("suite2/" + name), Created: 1761400000000 + int64(i), Version: version}
			opts := &envelope.SealOptions{Suite: envelope.Suite2, Rand: bytes.NewReader(random)}
			if signed {
				opts.Signer = &envelope.Signer{Type: envelope.SignerIngest, ID: signerID, Gen: 1, Key: signer.Ed25519, MLDSA: signer.MLDSA}
			}
			pt := pattern(s.size)
			data, err := envelope.Seal(hdr, []envelope.Recipient{{Type: envelope.RecipientEpochContent, ID: epochID, Gen: 1, HybridPublicKey: priv.PublicKey()}}, pt, opts)
			check(err)
			fileName := name + ".gml"
			path := filepath.Join(dir, fileName)
			if old, err := os.ReadFile(path); err == nil && sameVector(old, data, envelope.OpenOptions{ExpectedSuite: envelope.Suite2, Key: recipientKey, ResolveHybridSigner: resolve, AllowUnsigned: !signed}) {
				data = old
				fmt.Println("kept suite2/"+fileName, len(data), "bytes")
			} else {
				check(os.WriteFile(path, data, 0o644))
				fmt.Println("wrote suite2/"+fileName, len(data), "bytes")
			}
			files[name] = data
			f, err := envelope.Parse(data)
			check(err)
			ptSum := sha256.Sum256(pt)
			bh := sha256.New()
			nblocks := 0
			for _, b := range blocksOf(data, f) {
				bh.Write(b)
				nblocks++
			}
			v.Files = append(v.Files, fileVector{
				Name: name, File: fileName, Size: s.size, Signed: signed, Kind: uint8(kind),
				MailboxID: hex.EncodeToString(hdr.MailboxID[:]), Epoch: hdr.Epoch, FileID: hex.EncodeToString(hdr.FileID[:]),
				Created: hdr.Created, Version: f.Header.Version, Random: hex.EncodeToString(random), PlaintextSHA: hex.EncodeToString(ptSum[:]),
				NoncePrefix: hex.EncodeToString(f.Header.NoncePrefix[:]), Blocks: nblocks, BlockSHA256: hex.EncodeToString(bh.Sum(nil)),
				HeaderBytes: hex.EncodeToString(headerOf(data)),
			})
		}
	}
	b, err := json.MarshalIndent(v, "", " ")
	check(err)
	check(os.WriteFile(filepath.Join(dir, "vectors.json"), append(b, '\n'), 0o644))
	fmt.Println("wrote suite2/vectors.json")

	writeFixedHPKE(out)
	writeSuite2Corpus(out, files)
}

// hpkeVector is the layout of the HPKE vectors of RFC 9180 (as in
// testdata/hpke/rfc9180_*.json), reduced to the fields used.
type hpkeVector struct {
	Comment     string           `json:"comment"`
	Mode        int              `json:"mode"`
	KEM         int              `json:"kem_id"`
	KDF         int              `json:"kdf_id"`
	AEAD        int              `json:"aead_id"`
	Info        string           `json:"info"`
	SKR         string           `json:"skRm"`
	PKR         string           `json:"pkRm"`
	Enc         string           `json:"enc"`
	Encryptions []hpkeEncryption `json:"encryptions"`
	Exports     []hpkeExport     `json:"exports"`
}

type hpkeEncryption struct {
	AAD string `json:"aad"`
	PT  string `json:"pt"`
	CT  string `json:"ct"`
}

type hpkeExport struct {
	Context string `json:"exporter_context"`
	L       int    `json:"L"`
	Value   string `json:"exported_value"`
}

const fixedHPKEFile = "gomail_mlkem768x25519_hkdfsha256_aes256gcm_base.json"

// writeFixedHPKE writes the own fixed vector of (0x647a, HKDF-SHA256,
// AES-256-GCM), unless the existing file still opens.
func writeFixedHPKE(out string) {
	path := filepath.Join(out, "hpke", fixedHPKEFile)
	if old, err := os.ReadFile(path); err == nil && fixedHPKEOpens(old) {
		fmt.Println("kept hpke/" + fixedHPKEFile)
		return
	}
	seed := sha256.Sum256([]byte("envelope fixed hpke vector suite2 recipient"))
	sk, err := hpke.MLKEM768X25519().NewPrivateKey(seed[:])
	check(err)
	// info is the wrap info of a recipient entry (3.2): "gomail/v1/wrap"
	// || 0x00 || type 1 || id || gen 1.
	id := id16("fixed hpke vector")
	info := append([]byte("gomail/v1/wrap\x00\x01"), id[:]...)
	info = binary.BigEndian.AppendUint32(info, 1)
	enc, sender, err := hpke.NewSender(sk.PublicKey(), hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	check(err)
	v := hpkeVector{
		Comment: "Own fixed vector of HPKE base mode with MLKEM768-X25519 (KEM 0x647a), HKDF-SHA256 (1), AES-256-GCM (2), the suite of .gml files of suite 2 (specification 3.2). No published vector exists for this combination (PQ-Q3); this one was produced once with crypto/hpke of go1.27.5 and is kept unchanged, so that every change of the toolchain must still decrypt it (PQ-Q4). skRm is the 32-byte seed for hpke.MLKEM768X25519().NewPrivateKey, info the wrap info of a recipient entry. The encryptions are in sequence order.",
		Mode:    0, KEM: 0x647a, KDF: 1, AEAD: 2,
		Info: hex.EncodeToString(info),
		SKR:  hex.EncodeToString(seed[:]),
		PKR:  hex.EncodeToString(sk.PublicKey().Bytes()),
		Enc:  hex.EncodeToString(enc),
	}
	for i, pt := range [][]byte{pattern(32), {}, pattern(100)} {
		aad := sha256.Sum256(binary.BigEndian.AppendUint32([]byte("fixed hpke vector aad"), uint32(i)))
		ct, err := sender.Seal(aad[:], pt)
		check(err)
		v.Encryptions = append(v.Encryptions, hpkeEncryption{AAD: hex.EncodeToString(aad[:]), PT: hex.EncodeToString(pt), CT: hex.EncodeToString(ct)})
	}
	exp, err := sender.Export("gomail fixed vector export", 32)
	check(err)
	v.Exports = append(v.Exports, hpkeExport{Context: hex.EncodeToString([]byte("gomail fixed vector export")), L: 32, Value: hex.EncodeToString(exp)})
	b, err := json.MarshalIndent(v, "", " ")
	check(err)
	check(os.WriteFile(path, append(b, '\n'), 0o644))
	fmt.Println("wrote hpke/" + fixedHPKEFile)
}

// fixedHPKEOpens reports whether the stored fixed vector still decrypts
// and exports as recorded.
func fixedHPKEOpens(raw []byte) bool {
	var v hpkeVector
	if json.Unmarshal(raw, &v) != nil || v.KEM != 0x647a || v.KDF != 1 || v.AEAD != 2 {
		return false
	}
	un := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			return nil
		}
		return b
	}
	sk, err := hpke.MLKEM768X25519().NewPrivateKey(un(v.SKR))
	if err != nil || !bytes.Equal(sk.PublicKey().Bytes(), un(v.PKR)) {
		return false
	}
	r, err := hpke.NewRecipient(un(v.Enc), sk, hpke.HKDFSHA256(), hpke.AES256GCM(), un(v.Info))
	if err != nil {
		return false
	}
	for _, e := range v.Encryptions {
		pt, err := r.Open(un(e.AAD), un(e.CT))
		if err != nil || !bytes.Equal(pt, un(e.PT)) {
			return false
		}
	}
	for _, e := range v.Exports {
		got, err := r.Export(string(un(e.Context)), e.L)
		if err != nil || !bytes.Equal(got, un(e.Value)) {
			return false
		}
	}
	return true
}

// writeSuite2Corpus writes corpus entries of suite 2 for the existing
// fuzz target FuzzParseAndOpen: two small vector files and two files
// whose suite byte was changed (rejected by the parser).
func writeSuite2Corpus(out string, files map[string][]byte) {
	dir := filepath.Join(out, "fuzz", "FuzzParseAndOpen")
	check(os.MkdirAll(dir, 0o755))
	s1, err := os.ReadFile(filepath.Join(out, "one-byte-signed.gml"))
	check(err)
	relabel := func(data []byte, suite byte) []byte {
		d := bytes.Clone(data)
		d[5] = suite
		return d
	}
	entries := []struct {
		name string
		data []byte
	}{
		{"suite2-empty", files["empty"]},
		{"suite2-one-byte-signed", files["one-byte-signed"]},
		{"suite2-one-byte-signed-as-suite1", relabel(files["one-byte-signed"], 1)},
		{"suite2-suite1-one-byte-signed-as-suite2", relabel(s1, 2)},
	}
	for _, e := range entries {
		content := fmt.Sprintf("go test fuzz v1\n[]byte(%q)\n", e.data)
		check(os.WriteFile(filepath.Join(dir, e.name), []byte(content), 0o644))
		fmt.Println("wrote fuzz/FuzzParseAndOpen/" + e.name)
	}
}
