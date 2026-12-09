package witness

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/mod/sumdb/note"

	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/store"
	"github.com/tim-riep/go-mail/internal/translog"
)

// signerKeyPrefix starts every note signer key.
const signerKeyPrefix = "PRIVATE+KEY+"

// Keygen creates a witness key named name (CheckName) with randomness
// from r (crypto/rand if nil), writes the signer key to keyFile (0600,
// exclusive) and returns the verifier key line.
//
// The key file holds the signer key "PRIVATE+KEY+<name>+<hash>+<base64>"
// followed by one newline and nothing else; an existing file is never
// replaced (ErrKey wrapping store.ErrExists).
func Keygen(name, keyFile string, r io.Reader) (vkey string, err error) {
	if err := CheckName(name); err != nil {
		return "", fmt.Errorf("%w: %w", ErrKey, err)
	}
	if keyFile == "" {
		return "", fmt.Errorf("%w: no key file", ErrKey)
	}
	if r == nil {
		r = rand.Reader
	}
	skey, vkey, err := note.GenerateKey(r, name)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrKey, err)
	}
	if err := store.CreatePrivateFileAtomic(keyFile, []byte(skey+"\n")); err != nil {
		return "", fmt.Errorf("%w: %w", ErrKey, err)
	}
	return vkey, nil
}

// Hybrid witness keys (version 1.5, PLAN 2.7, Entwurf 2.10). The key
// data of a hybrid key line starts with translog.NoteAlgHybrid (0xff),
// directly followed by the identifier translog.NoteHybridID (30 bytes,
// compared byte for byte), then
//
//	public:  Ed25519 key (32 B) || ML-DSA-65 key (1,952 B)   2,015 bytes in all
//	private: Ed25519 seed (32 B) || ML-DSA-65 seed (32 B)    95 bytes in all
//
// The public line is "<name>+<hash>+<base64>", the private line
// "PRIVATE+KEY+<name>+<hash>+<base64>". <hash> is in both the key hash of
// note over the public key (translog.NoteKeyHash with
// translog.HybridNoteKey), eight lower-case hex digits, never a hash over
// the seeds. Base64 is the standard encoding with padding; a line is
// decoded strictly, encoded again and compared with the input, so that
// there is exactly one spelling of every key, and the hash is computed
// again and compared. The form of a line is its algorithm byte (the
// statement of 3.8, last paragraph), never its length.
const (
	// hybridPublicKeyData and hybridPrivateKeyData are the sizes of the
	// key data of a hybrid line.
	hybridPublicKeyData  = translog.NoteHybridKeySize
	hybridPrivateKeyData = 1 + len(translog.NoteHybridID) + ed25519.SeedSize + mldsa.PrivateKeySize
)

// KeygenHybrid creates a hybrid witness key named name (CheckName): an
// Ed25519 seed and an ML-DSA-65 seed of 32 bytes each, read in this order
// from r (crypto/rand if nil). It writes the private line
// "PRIVATE+KEY+<name>+<hash>+<base64(0xff || identifier || Ed25519 seed
// || ML-DSA seed)>" and one newline to keyFile (0600, exclusive, never
// replaced: ErrKey wrapping store.ErrExists) and returns the public line
// (HybridVerifierKey). Keygen stays Ed25519; gomail-witness keygen calls
// Keygen until P8.
func KeygenHybrid(name, keyFile string, r io.Reader) (vkey string, err error) {
	if err := CheckName(name); err != nil {
		return "", fmt.Errorf("%w: %w", ErrKey, err)
	}
	if keyFile == "" {
		return "", fmt.Errorf("%w: no key file", ErrKey)
	}
	if r == nil {
		r = rand.Reader
	}
	data := make([]byte, 0, hybridPrivateKeyData)
	data = append(data, translog.NoteAlgHybrid)
	data = append(data, translog.NoteHybridID...)
	seeds := make([]byte, ed25519.SeedSize+mldsa.PrivateKeySize)
	defer keys.Wipe(seeds)
	if _, err := io.ReadFull(r, seeds); err != nil {
		return "", fmt.Errorf("%w: %v", ErrKey, err)
	}
	data = append(data, seeds...)
	defer keys.Wipe(data)
	priv, err := hybridKeyFromSeeds(seeds[:ed25519.SeedSize], seeds[ed25519.SeedSize:])
	if err != nil {
		return "", err
	}
	defer priv.Zero()
	vkey, err = HybridVerifierKey(name, priv.Public())
	if err != nil {
		return "", err
	}
	hash := vkey[len(name)+1 : len(name)+9]
	line := []byte(signerKeyPrefix + name + "+" + hash + "+")
	line = base64.StdEncoding.AppendEncode(line, data)
	line = append(line, '\n')
	defer keys.Wipe(line)
	if err := store.CreatePrivateFileAtomic(keyFile, line); err != nil {
		return "", fmt.Errorf("%w: %w", ErrKey, err)
	}
	return vkey, nil
}

// hybridKeyFromSeeds returns the hybrid key of an Ed25519 seed and an
// ML-DSA-65 seed (the seed xi of FIPS 204).
func hybridKeyFromSeeds(ed, ml []byte) (*keys.HybridPrivateKey, error) {
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), ml)
	if err != nil {
		return nil, fmt.Errorf("%w: ML-DSA-65 seed", ErrKey)
	}
	return &keys.HybridPrivateKey{Ed25519: ed25519.NewKeyFromSeed(ed), MLDSA: sk}, nil
}

// HybridVerifierKey returns the public line "<name>+<hash>+<base64>" of
// the hybrid key pub (see "Hybrid witness keys"): the output of
// KeygenHybrid and the value of gomail-witness serve --log-key (name
// translog.LogSignerName) or of a --witness line (P8). name follows
// note's rule for names; witnesses use CheckName.
func HybridVerifierKey(name string, pub *keys.HybridPublicKey) (string, error) {
	if err := checkKeyName(name); err != nil {
		return "", err
	}
	k := translog.HybridNoteKey(pub)
	if k == nil {
		return "", fmt.Errorf("%w: not a hybrid key", ErrKey)
	}
	return fmt.Sprintf("%s+%08x+%s", name, translog.NoteKeyHash(name, k), base64.StdEncoding.EncodeToString(k)), nil
}

// checkKeyName reports whether name may stand in a hybrid key line: 1 to
// MaxName bytes of printable ASCII (0x21 to 0x7e) without "+", the rule
// of CheckName without its exclusion of translog.LogSignerName (the log
// key line uses that name).
func checkKeyName(name string) error {
	if name == translog.LogSignerName {
		return nil
	}
	if err := CheckName(name); err != nil {
		return fmt.Errorf("%w: %w", ErrKey, err)
	}
	return nil
}

// splitKeyLine splits "<name>+<hash>+<base64>" into its three fields.
// The name contains no "+" (checkKeyName), the hash is exactly eight
// lower-case hex digits; base64 may contain "+".
func splitKeyLine(line string) (name, hash, b64 string, ok bool) {
	parts := strings.SplitN(line, "+", 3)
	if len(parts) != 3 || len(parts[1]) != 8 {
		return "", "", "", false
	}
	for _, c := range parts[1] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", "", "", false
		}
	}
	return parts[0], parts[1], parts[2], true
}

// decodeKeyData decodes the base64 field of a key line strictly and
// canonically: standard base64 with padding, no other spelling (the two
// unused bits of the last group must be zero, Entwurf 2.10).
func decodeKeyData(b64 string) ([]byte, bool) {
	raw, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != b64 {
		keys.Wipe(raw)
		return nil, false
	}
	return raw, true
}

// isHybridLine reports whether the key data of the line "<name>+<hash>+
// <base64>" starts with the algorithm byte of the hybrid form
// (translog.NoteAlgHybrid). A line it cannot read is not hybrid; the
// reader of the Ed25519 form (note) then refuses it as before.
func isHybridLine(line string) bool {
	parts := strings.SplitN(line, "+", 3)
	if len(parts) != 3 {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(parts[2])
	defer keys.Wipe(raw)
	return err == nil && len(raw) > 0 && raw[0] == translog.NoteAlgHybrid
}

// hybridKeyData checks the algorithm byte and the identifier of the key
// data raw and returns the bytes after them, which must be exactly size
// bytes; keys.ErrForm when the algorithm byte is not that of the hybrid
// form.
func hybridKeyData(raw []byte, size int) ([]byte, error) {
	if len(raw) == 0 || raw[0] != translog.NoteAlgHybrid {
		return nil, fmt.Errorf("%w: %w: not a hybrid key", ErrKey, keys.ErrForm)
	}
	id := raw[1:]
	if len(id) < len(translog.NoteHybridID) || !bytes.Equal(id[:len(translog.NoteHybridID)], []byte(translog.NoteHybridID)) {
		return nil, fmt.Errorf("%w: unknown identifier of a hybrid key", ErrKey)
	}
	rest := id[len(translog.NoteHybridID):]
	if len(rest) != size {
		return nil, fmt.Errorf("%w: hybrid key has wrong length", ErrKey)
	}
	return rest, nil
}

// ParseHybridVerifierKey reads a public line of a hybrid key (see
// "Hybrid witness keys"): "<name>+<hash>+<base64>" with a name of 1 to
// MaxName bytes of printable ASCII without "+", the hash as eight
// lower-case hex digits, the key data in canonical base64 (decoded
// strictly and compared after encoding it again), the algorithm byte
// 0xff (keys.ErrForm otherwise), the identifier compared byte for byte,
// then exactly 32 + 1,952 bytes, and the hash computed again. Errors wrap
// ErrKey. It returns the name and the key; the caller checks the name
// (CheckName for a witness, translog.LogSignerName for the log key).
func ParseHybridVerifierKey(vkey string) (string, *keys.HybridPublicKey, error) {
	name, hash, b64, ok := splitKeyLine(vkey)
	if !ok {
		return "", nil, fmt.Errorf("%w: malformed key line", ErrKey)
	}
	if err := checkKeyName(name); err != nil {
		return "", nil, err
	}
	raw, ok := decodeKeyData(b64)
	if !ok {
		return "", nil, fmt.Errorf("%w: key line not in canonical base64", ErrKey)
	}
	rest, err := hybridKeyData(raw, hybridPublicKeyData-1-len(translog.NoteHybridID))
	if err != nil {
		return "", nil, err
	}
	pub, err := keys.NewHybridPublicKey(rest[:ed25519.PublicKeySize], rest[ed25519.PublicKeySize:])
	if err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrKey, err)
	}
	if fmt.Sprintf("%08x", translog.NoteKeyHash(name, raw)) != hash {
		return "", nil, fmt.Errorf("%w: key hash does not match the key", ErrKey)
	}
	return name, pub, nil
}

// loadHybridKey reads the private line of a hybrid key (see "Hybrid
// witness keys"): the name a witness name (CheckName), the key data in
// canonical base64 with the algorithm byte, the identifier and exactly
// the two seeds, and the hash that of the public key. It returns the
// hybrid signer and verifier of the key.
func loadHybridKey(line string) (note.Signer, note.Verifier, error) {
	name, hash, b64, ok := splitKeyLine(strings.TrimPrefix(line, signerKeyPrefix))
	if !ok {
		return nil, nil, fmt.Errorf("%w: malformed signer key", ErrKey)
	}
	if err := CheckName(name); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrKey, err)
	}
	raw, ok := decodeKeyData(b64)
	if !ok {
		return nil, nil, fmt.Errorf("%w: signer key not in canonical base64", ErrKey)
	}
	defer keys.Wipe(raw)
	seeds, err := hybridKeyData(raw, ed25519.SeedSize+mldsa.PrivateKeySize)
	if err != nil {
		return nil, nil, err
	}
	priv, err := hybridKeyFromSeeds(seeds[:ed25519.SeedSize], seeds[ed25519.SeedSize:])
	if err != nil {
		return nil, nil, err
	}
	pub := priv.Public()
	if fmt.Sprintf("%08x", translog.NoteKeyHash(name, translog.HybridNoteKey(pub))) != hash {
		priv.Zero()
		return nil, nil, fmt.Errorf("%w: key hash does not match the key", ErrKey)
	}
	signer, err := translog.NewHybridWitnessSigner(name, priv)
	if err != nil {
		priv.Zero()
		return nil, nil, fmt.Errorf("%w: %v", ErrKey, err)
	}
	v, err := translog.NewHybridWitnessVerifier(name, pub)
	if err != nil {
		priv.Zero()
		return nil, nil, fmt.Errorf("%w: %v", ErrKey, err)
	}
	if v.KeyHash() != signer.KeyHash() {
		priv.Zero()
		return nil, nil, fmt.Errorf("%w: key hash does not match the key", ErrKey)
	}
	return signer, v, nil
}

// loadKey is loadKeyForm without the form. New calls loadKeyForm;
// loadKey stays only for the existing tests (P6).
func loadKey(path string) (note.Signer, note.Verifier, error) {
	signer, v, _, err := loadKeyForm(path)
	return signer, v, err
}

// loadKeyForm reads a key file written by Keygen or KeygenHybrid:
// owner-only rights, at most MaxKeyFile bytes, exactly one signer key
// line with a valid witness name. It returns the signer and the verifier
// of the same key and its form: hybrid when the key data of the line
// starts with the algorithm byte 0xff (loadHybridKey), Ed25519 otherwise
// (note.NewSigner, as before version 1.5).
func loadKeyForm(path string) (note.Signer, note.Verifier, bool, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, nil, false, fmt.Errorf("%w: %w", ErrKey, err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, nil, false, fmt.Errorf("%w: rights %04o, the key file must be 0600", ErrKey, fi.Mode().Perm())
	}
	data, err := store.ReadFileLimited(path, MaxKeyFile)
	if err != nil {
		return nil, nil, false, fmt.Errorf("%w: %w", ErrKey, err)
	}
	defer keys.Wipe(data)
	line, ok := strings.CutSuffix(string(data), "\n")
	if !ok || strings.ContainsAny(line, "\r\n") || !strings.HasPrefix(line, signerKeyPrefix) {
		return nil, nil, false, fmt.Errorf("%w: not a note signer key line", ErrKey)
	}
	if isHybridLine(strings.TrimPrefix(line, signerKeyPrefix)) {
		signer, v, err := loadHybridKey(line)
		if err != nil {
			return nil, nil, false, err
		}
		return signer, v, true, nil
	}
	signer, err := note.NewSigner(line)
	if err != nil {
		return nil, nil, false, fmt.Errorf("%w: malformed signer key", ErrKey)
	}
	if err := CheckName(signer.Name()); err != nil {
		return nil, nil, false, fmt.Errorf("%w: %w", ErrKey, err)
	}
	// note.NewSigner has checked the form "<name>+<hash>+<data>" and the
	// hash; the name contains no "+" (CheckName), so the key data is the
	// third field. It is the algorithm byte 1 and the Ed25519 seed.
	parts := strings.SplitN(strings.TrimPrefix(line, signerKeyPrefix), "+", 3)
	if len(parts) != 3 {
		return nil, nil, false, fmt.Errorf("%w: malformed signer key", ErrKey)
	}
	raw, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(raw) != 1+ed25519.SeedSize || raw[0] != 1 {
		keys.Wipe(raw)
		return nil, nil, false, fmt.Errorf("%w: malformed signer key", ErrKey)
	}
	priv := ed25519.NewKeyFromSeed(raw[1:])
	pub := priv.Public().(ed25519.PublicKey)
	keys.Wipe(raw)
	keys.Wipe(priv)
	v, err := translog.NewWitnessVerifier(signer.Name(), pub)
	if err != nil {
		return nil, nil, false, fmt.Errorf("%w: %v", ErrKey, err)
	}
	if v.KeyHash() != signer.KeyHash() {
		return nil, nil, false, fmt.Errorf("%w: key hash does not match the key", ErrKey)
	}
	return signer, v, false, nil
}
