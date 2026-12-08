package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"encoding/hex"
	"path/filepath"

	"github.com/tim-riep/go-mail/internal/keys"
)

// Vectors of specification 1.5 (hybrid keys). They go into files of their
// own; the files of phase 0 stay byte-identical.

type hybridSeedVector struct {
	Name string `json:"name"`
	Seed string `json:"seed"`
	User struct {
		RootMLDSA     keyVector   `json:"root_mldsa65"`
		IdentityMLDSA []keyVector `json:"identity_mldsa65"`
		UnwrapHybrid  []keyVector `json:"unwrap_mlkem768x25519"`
	} `json:"user"`
	Platform struct {
		IdentityMLDSA []keyVector `json:"identity_mldsa65"`
		AdminMLDSA    []keyVector `json:"admin_mldsa65"`
		IngestMLDSA   []keyVector `json:"ingest_mldsa65"`
	} `json:"platform"`
}

type hybridSigVector struct {
	Domain    string `json:"domain"`
	Signature string `json:"sig"`
}

type hybridSigVectors struct {
	Comment       string            `json:"comment"`
	Seed          string            `json:"seed"`
	Ed25519Public string            `json:"ed25519_public"`
	MLDSAPublic   string            `json:"mldsa65_public"`
	Body          string            `json:"body"`
	Signatures    []hybridSigVector `json:"signatures"`
}

type hybridCertVectors struct {
	Comment      string   `json:"comment"`
	Seed         string   `json:"seed"`
	RootPub      string   `json:"root_pub"`
	RootMLDSAPub string   `json:"root_mldsa_pub"`
	Generations  []string `json:"generations"` // hex encodings of hybrid generation certificates 1..3
	// Hybrid platform certificates signed by the hybrid platform
	// identity generation 1 derived from the same seed.
	PlatformIdentityPub      string `json:"platform_identity_pub"`
	PlatformIdentityMLDSAPub string `json:"platform_identity_mldsa_pub"`
	IngestCert               string `json:"ingest_cert"`
	AdminCert                string `json:"admin_cert"`
	PlatformSuccession       string `json:"platform_succession"`
}

type keystoreV2Vector struct {
	Comment       string `json:"comment"`
	Passphrase    string `json:"passphrase"`
	Generation    uint32 `json:"generation"`
	Identity      string `json:"identity_seed"`
	Unwrap        string `json:"unwrap_priv"`
	UnwrapHybrid  string `json:"unwrap_hybrid_seed"`
	IdentityMLDSA string `json:"identity_mldsa_seed"`
	Random        string `json:"random"`
	File          string `json:"file"`
}

// writeHybrid writes the vectors of specification 1.5 into new files.
func writeHybrid(out string) {
	// Derivations of all new labels, generations 1 to 3.
	var dv struct {
		Comment string             `json:"comment"`
		Seeds   []hybridSeedVector `json:"seeds"`
	}
	dv.Comment = "HKDF derivation of the labels of specification 1.5 (2.2 and 2.3) from the three fixed seeds of derive_vectors.json, generations 1 to 3. secret is the 32 derived bytes: the seed xi of FIPS 204 passed to mldsa.NewPrivateKey(mldsa.MLDSA65(), secret), or the seed passed to hpke.MLKEM768X25519().NewPrivateKey(secret); public is the encoded public key (1952 or 1216 bytes). The recovery recipient uses unwrap_mlkem768x25519 of generation 1 (RecoveryGen)."
	for _, s := range seeds() {
		seed := s.seed
		var v hybridSeedVector
		v.Name = s.name
		v.Seed = hex.EncodeToString(seed[:])
		u := keys.DeriveUser(&seed)
		p := keys.DerivePlatform(&seed)
		rm, err := u.RootKeyMLDSA()
		check(err)
		v.User.RootMLDSA = mlVec(0, rm)
		for g := uint32(1); g <= 3; g++ {
			im, err := u.IdentityKeyMLDSA(g)
			check(err)
			v.User.IdentityMLDSA = append(v.User.IdentityMLDSA, mlVec(g, im))
			uh, err := u.UnwrapKeyHybrid(g)
			check(err)
			v.User.UnwrapHybrid = append(v.User.UnwrapHybrid, kemVec(g, uh))
			pi, err := p.IdentityKeyMLDSA(g)
			check(err)
			v.Platform.IdentityMLDSA = append(v.Platform.IdentityMLDSA, mlVec(g, pi))
			pa, err := p.AdminKeyMLDSA(g)
			check(err)
			v.Platform.AdminMLDSA = append(v.Platform.AdminMLDSA, mlVec(g, pa))
			pg, err := p.IngestKeyMLDSA(g)
			check(err)
			v.Platform.IngestMLDSA = append(v.Platform.IngestMLDSA, mlVec(g, pg))
		}
		dv.Seeds = append(dv.Seeds, v)
	}
	writeJSON(filepath.Join(out, "derive_hybrid_vectors.json"), dv)

	// Hybrid signatures under every short name, "note" included.
	seed := seeds()[1].seed
	u := keys.DeriveUser(&seed)
	id, err := u.HybridIdentityKey(1)
	check(err)
	body := []byte("gomail/v1 hybrid signature vector body\x00\x01\xff")
	sv := hybridSigVectors{
		Comment:       "Hybrid signatures (3.7) by the hybrid identity of generation 1 of the user derived from seed: sig = Ed25519(M') || ML-DSA-65(M', context \"gomail/v1/hsig\"), M' = \"gomail/v1/hsig/\" || domain || 0x00 || body, ML-DSA signed deterministically (rnd = 32 zero bytes).",
		Seed:          hex.EncodeToString(seed[:]),
		Ed25519Public: hex.EncodeToString(id.Ed25519.Public().(ed25519.PublicKey)),
		MLDSAPublic:   hex.EncodeToString(id.MLDSA.PublicKey().Bytes()),
		Body:          hex.EncodeToString(body),
	}
	for _, d := range []string{
		keys.DomainPlatformCert, keys.DomainPlatformSuccession, keys.DomainUserGen, keys.DomainEpoch,
		keys.DomainAddress, keys.DomainCheckpoint, keys.DomainUser, keys.DomainInvite, keys.DomainWrapAccept,
		keys.DomainMail, keys.DomainMeta, keys.DomainPending, keys.DomainWrap, keys.DomainIndex, keys.DomainNote,
	} {
		sig, err := keys.SignHybrid(id, d, body)
		check(err)
		sv.Signatures = append(sv.Signatures, hybridSigVector{Domain: d, Signature: hex.EncodeToString(sig)})
	}
	writeJSON(filepath.Join(out, "sig_hybrid_vectors.json"), sv)

	// Hybrid certificates from the "counter" seed.
	root, err := u.HybridRootKey()
	check(err)
	cv := hybridCertVectors{
		Comment:      "Hybrid generation certificates 1..3 of the user derived from seed, signed by the hybrid root; hybrid platform certificates and the hybrid succession to generation 2 signed by the hybrid platform identity generation 1 of the same seed. created (generation certificates) = 1761400000000 ms + gen, valid_from (platform records) = 1761400000000 ms.",
		Seed:         hex.EncodeToString(seed[:]),
		RootPub:      hex.EncodeToString(root.Ed25519.Public().(ed25519.PublicKey)),
		RootMLDSAPub: hex.EncodeToString(root.MLDSA.PublicKey().Bytes()),
	}
	for g := uint32(1); g <= 3; g++ {
		hid, err := u.HybridIdentityKey(g)
		check(err)
		uw, err := u.UnwrapKey(g)
		check(err)
		uh, err := u.UnwrapKeyHybrid(g)
		check(err)
		c, err := keys.NewHybridGenerationCert(root, g, hid.Public(), uw.PublicKey(), uh.PublicKey(), created+int64(g))
		check(err)
		cv.Generations = append(cv.Generations, hexEncode(c.Encode()))
	}
	p := keys.DerivePlatform(&seed)
	pid, err := p.HybridIdentityKey(1)
	check(err)
	cv.PlatformIdentityPub = hex.EncodeToString(pid.Ed25519.Public().(ed25519.PublicKey))
	cv.PlatformIdentityMLDSAPub = hex.EncodeToString(pid.MLDSA.PublicKey().Bytes())
	ingest, err := p.HybridIngestKey(1)
	check(err)
	ic, err := keys.NewHybridPlatformCert(pid, 1, keys.RoleIngest, 1, ingest.Public(), created)
	check(err)
	cv.IngestCert = hexEncode(ic.Encode())
	admin, err := p.HybridAdminKey(1)
	check(err)
	ac, err := keys.NewHybridPlatformCert(pid, 1, keys.RoleAdmin, 1, admin.Public(), created)
	check(err)
	cv.AdminCert = hexEncode(ac.Encode())
	pid2, err := p.HybridIdentityKey(2)
	check(err)
	succ, err := keys.NewHybridPlatformSuccession(pid, 2, pid2.Public(), created)
	check(err)
	cv.PlatformSuccession = hexEncode(succ.Encode())
	writeJSON(filepath.Join(out, "cert_hybrid_vectors.json"), cv)

	// Key store of version 2 with fixed salt and nonce.
	hid, err := u.HybridIdentityKey(1)
	check(err)
	uw, err := u.UnwrapKey(1)
	check(err)
	uh, err := u.UnwrapKeyHybrid(1)
	check(err)
	uhSeed, err := uh.Bytes()
	check(err)
	random := bytes.Repeat([]byte{0x5c}, 28)
	ks := &keys.HybridKeystore{Generation: 1, Identity: hid.Ed25519, Unwrap: uw, IdentityMLDSA: hid.MLDSA, UnwrapHybrid: uh}
	file, err := ks.Seal([]byte("version 1.5 test passphrase"), bytes.NewReader(random))
	check(err)
	writeJSON(filepath.Join(out, "keystore_v2_vector.json"), keystoreV2Vector{
		Comment:       "Key store of version 2 (hybrid user) of generation 1 of the counter seed, sealed with the default Argon2id parameters, salt and nonce taken from the fixed random bytes.",
		Passphrase:    "version 1.5 test passphrase",
		Generation:    1,
		Identity:      hex.EncodeToString(hid.Ed25519.Seed()),
		Unwrap:        hex.EncodeToString(uw.Bytes()),
		UnwrapHybrid:  hex.EncodeToString(uhSeed),
		IdentityMLDSA: hex.EncodeToString(hid.MLDSA.Bytes()),
		Random:        hex.EncodeToString(random),
		File:          hex.EncodeToString(file),
	})
}

func mlVec(gen uint32, k *mldsa.PrivateKey) keyVector {
	return keyVector{Gen: gen, Secret: hex.EncodeToString(k.Bytes()), Public: hex.EncodeToString(k.PublicKey().Bytes())}
}

// kemVec records the seed of an MLKEM768-X25519 key. Bytes returns the
// key's own seed slice; it is only read here.
func kemVec(gen uint32, k hpke.PrivateKey) keyVector {
	seed, err := k.Bytes()
	check(err)
	return keyVector{Gen: gen, Secret: hex.EncodeToString(seed), Public: hex.EncodeToString(k.PublicKey().Bytes())}
}
