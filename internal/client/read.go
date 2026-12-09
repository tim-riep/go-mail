package client

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"

	"github.com/tim-riep/go-mail/internal/envelope"
	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/store"
	"github.com/tim-riep/go-mail/internal/translog"
)

// ErrPlatformRevoked: a file is signed by an ingest generation that pin
// field 7 revokes, and its receipt (creation) time is not before the
// generation's revoked_at_time (D93 (2), task 21b). It wraps ErrPlatform;
// the fixed cause of a warning is "Generation widerrufen" (warnCause).
var ErrPlatformRevoked = fmt.Errorf("%w: generation revoked", ErrPlatform)

// certReadHook is called by tests in ingestKeyFor right after
// ingest-<gen>.cert was read, so that a test can replace the file before
// anything else happens; nil in production.
var certReadHook func(gen uint32)

// ingestKeyFor returns the ingest key of generation gen (2.3, section 7):
// ingest-<gen>.cert signed by the platform identity of its identity_gen
// (the key of the pin's identity list, or above the list the key named
// by the valid logged successions, translog doc.go "Validity rules") and
// a valid entry of the log (CheckPlatform; a certificate the pin's field
// 7 makes invalid at its index is none). until is valid_from of
// ingest-<gen+1>.cert once that is a valid entry of the log (Lookup):
// the supersession rule (translog doc.go "Platform generations",
// Log.CheckPlatform), the generation signs validly only metadata
// received before it. When pin field 7 revokes generation gen or the
// identity generation that issued its certificate (D93 (2), its addendum;
// Verifier.RevokedCertAtTime), it signs validly only files received
// (created) before that revoked_at_time, whatever until is (revokedFor,
// ErrPlatformRevoked). The cache is emptied whenever the reference head
// changes (refreshLog).
//
// ingest-<gen>.cert is read once (store.ReadPlatformCertRaw, task 23).
func (c *Client) ingestKeyFor(gen uint32) (ingestKey, error) {
	c.mu.Lock()
	k, ok := c.ingest[gen]
	c.mu.Unlock()
	if ok {
		return k, nil
	}
	// One read of ingest-<gen>.cert (task 23): the signature, the key and
	// the comparison with the log all work on raw. A second read for the
	// log would let a file replaced in between pass the log with the
	// logged certificate while the key came from another one.
	cert, raw, err := c.st.ReadPlatformCertRaw(keys.RoleIngest, gen)
	if err != nil {
		return ingestKey{}, fmt.Errorf("%w: ingest-%d.cert: %v", ErrPlatform, gen, err)
	}
	if certReadHook != nil {
		certReadHook(gen)
	}
	idKey, err := c.identityKey(cert.IdentityGen)
	if err != nil {
		return ingestKey{}, err
	}
	if err := cert.Verify(idKey); err != nil {
		return ingestKey{}, fmt.Errorf("%w: %v", ErrPlatform, err)
	}
	name := store.PlatformFileName("ingest", gen, "cert")
	// The certificate in the log (2.3, 7); a certificate of a revoked
	// generation or by a revoked identity generation logged from
	// revoked_at_size on is no valid entry (D93 (2)).
	if err := c.logged(func(l translog.Log) error { return l.CheckPlatform(name, raw) }); err != nil {
		return ingestKey{}, err
	}
	k = ingestKey{pub: cert.Pub, validFrom: cert.ValidFrom, gen: gen, issuer: cert.IdentityGen}
	if gen < ^uint32(0) {
		next, err := c.lg.log.Lookup(translog.KindPlatform, []byte(store.PlatformFileName("ingest", gen+1, "cert")))
		if err != nil {
			return ingestKey{}, err
		}
		if len(next) > 0 {
			nc, err := keys.DecodePlatformCert(next[0].Content)
			if err != nil {
				return ingestKey{}, fmt.Errorf("%w: %v", ErrPlatform, err)
			}
			k.until, k.superseded = nc.ValidFrom, true
		}
	}
	c.mu.Lock()
	c.ingest[gen] = k
	c.mu.Unlock()
	return k, nil
}

// revokedFor reports whether pin field 7 makes a signature of this
// generation on a file received (created) at t invalid (D93 (2) and its
// addendum): the generation or the identity generation that issued its
// certificate is revoked and t is not before that revoked_at_time
// (Verifier.RevokedCertAtTime).
func (k ingestKey) revokedFor(v *translog.Verifier, t int64) bool {
	return v.RevokedCertAtTime(store.KeyRoleIngest, k.gen, k.issuer, t)
}

// checkReceivedCovered is the check of pin field 7 for metadata a user
// signed (version 2 or later, a flag change or a takeover, K4): the
// version does not name the ingest generation that signed version 1, so
// the receipt time t must lie in the interval of an ingest generation
// whose certificate is a valid entry of the log (ingestKeyFor: from its
// valid_from to valid_from of the next generation's certificate) and
// that generation must not be revoked at t, directly or through the
// identity generation that issued its certificate (revokedFor; D93 (2)
// and its addendum, task 21b rework after review, finding F2). The
// same rule judges the heads (translog LogKey.Covers and
// RevokedCertAtTime): at most one generation covers a time. Otherwise a
// device with an older pin, which accepted a mail of a revoked
// generation received from revoked_at_time on, would launder it by a
// flag change into a version no ingest check applies to. A time no
// generation covers (before valid_from of generation 1) is ErrPlatform;
// one in the interval of a revoked generation from its revoked_at_time
// on is ErrPlatformRevoked ("Generation widerrufen").
//
// What it cannot see without a format change: version 1 signed by a
// revoked generation with a receipt time in the interval of another,
// valid generation (an older pin's device accepted it because that
// generation's certificate was not yet in its log); the new version
// passes when the generation that covers the time is not revoked.
func (c *Client) checkReceivedCovered(t int64) error {
	for gen := uint32(1); ; gen++ {
		k, err := c.ingestKeyFor(gen)
		if err != nil {
			return err
		}
		if t < k.validFrom {
			return fmt.Errorf("%w: no ingest generation valid at receipt", ErrPlatform)
		}
		if k.superseded && t >= k.until {
			// ingestKeyFor sets superseded only below the largest
			// generation: gen+1 does not overflow.
			continue
		}
		if k.revokedFor(c.lg.v, t) {
			return fmt.Errorf("%w: %w: ingest generation %d, which covers the receipt time, revoked by the pin", ErrPlatformRevoked, translog.ErrRevoked, gen)
		}
		return nil
	}
}

// identityKey returns the key of platform identity generation gen: from
// the pin's identity list (field 8), or, above it, from the chain of
// valid successions identity-<g>.succ in the log, each verified with the
// key of generation g-1 (translog doc.go "Validity rules", "Pin"); never
// from the data directory alone.
//
// It returns an Ed25519 key, with which its callers check Ed25519
// certificates and signatures. Under a hybrid pin (field 9) every
// identity is hybrid, and its Ed25519 part alone must never verify
// anything (3.5 rule 8): identityKey then refuses (ErrPlatform, with
// keys.ErrForm) until the client checks platform keys in hybrid form
// (P5). The identity list comes with its ML-DSA keys (AnchorFromPin).
func (c *Client) identityKey(gen uint32) (ed25519.PublicKey, error) {
	if c.cfg.Pin.IsHybrid() {
		return nil, fmt.Errorf("%w: %w: hybrid platform identity", ErrPlatform, keys.ErrForm)
	}
	ids, _ := translog.AnchorFromPin(c.cfg.Pin)
	if k, ok := translog.IdentityKey(ids, gen); ok {
		return k, nil
	}
	if gen == 0 || len(ids) == 0 || uint64(gen) > uint64(len(ids))+translog.MaxIdentities {
		return nil, fmt.Errorf("%w: identity generation %d unknown", ErrPlatform, gen)
	}
	key := ids[len(ids)-1].Pub
	for g := uint32(len(ids)) + 1; g <= gen; g++ {
		ents, err := c.lg.log.Lookup(translog.KindPlatform, []byte(store.PlatformFileName("identity", g, "succ")))
		if err != nil {
			return nil, err
		}
		if len(ents) == 0 {
			return nil, fmt.Errorf("%w: succession to identity generation %d not in the log", ErrPlatform, g)
		}
		sc, err := keys.DecodePlatformSuccession(ents[0].Content)
		if err != nil || sc.Gen != g || sc.Verify(key, g-1) != nil {
			return nil, fmt.Errorf("%w: succession to identity generation %d", ErrPlatform, g)
		}
		key = sc.Pub
	}
	return key, nil
}

// Mail is the checked metadata of one mail.
type Mail struct {
	ID    store.ID
	Epoch uint32
	Meta  *store.MailMeta
	// file is the SHA-256 of the metadata file that was checked; a flag
	// change replaces exactly this file (K4 point 1).
	file [32]byte
}

// checkMeta opens and checks <mail-id>.meta.gml (section 7). It returns
// the metadata only if every check passed:
//   - kind meta, mailbox, file ID and folder as named by its location,
//   - epoch in the verified chain and not discarded, suite of the epoch,
//   - version 1 signed by a certified ingest key valid at the time of
//     receipt (from valid_from, before a revoked generation's
//     revoked_at_time, ErrPlatformRevoked, and before valid_from of the
//     next generation; ingestKeyFor); a later version (a flag change,
//     section 7, K4) signed by a user member (kind 1) of the epoch with
//     the current generation of its user.rec, or with a revoked generation if this client's check
//     record names exactly this file and was made before the revocation
//     the log shows (2.2 rule 4, S13, task 09b; checkedBefore): then the
//     client takes the file over and signs it again as version + 1
//     (resignMeta), except during step 2 of DeviceLost. Without such a
//     record the file is not used (errNotChecked, the caller warns with
//     the mail ID only). For such a later version the receipt time must
//     lie in the interval of a logged ingest generation that pin field 7
//     does not revoke at it (checkReceivedCovered: ErrPlatformRevoked,
//     or ErrPlatform before the first generation). A user signature on
//     version 1 and an ingest signature on a later version are rejected,
//   - signature over the file and the fields of section 7 (meta-signed),
//   - receipt time equal to the creation time of the file and version
//     equal to the header,
//   - the epoch rule of 2.4 (checkEpochRule): the epoch had begun at
//     receipt and no newer epoch that is not discarded had begun,
//   - the address assignment at receipt in the log (ErrAddress; one in
//     force of a superseded admin generation ErrAddressSuperseded,
//     addressErr). An assignment that pin field 7 makes invalid (its
//     admin generation, or the identity generation that issued its
//     certificate, revoked at its log index, D93 (2)) is no valid entry
//     of the audited tree and assigns nothing: ErrAddress with
//     translog.ErrNotInLog ("Adresse nicht zugeordnet"), or the older
//     assignment it would have replaced stays in force,
//   - version not older than the highest seen, and epoch, receipt time
//     and mail hash equal to those remembered for the mail (the first
//     version seen), and for the highest version seen the same file
//     (SHA-256 of the metadata file, task 09b).
//
// The highest version, the memo and the check record of a file signed by
// a user are noted in the state in memory only; the caller saves them
// once with saveSeen before it returns anything that depends on them
// (task 09, addendum).
func (c *Client) checkMeta(ch *chain, folder, id store.ID) (*Mail, error) {
	mbx := ch.mailbox.ID
	data, err := c.st.ReadMeta(mbx, folder, id)
	if err != nil {
		return nil, fmt.Errorf("%w: metadata: %v", ErrNotFound, err)
	}
	f, err := envelope.Parse(data)
	if err != nil {
		return nil, err
	}
	h := f.Header
	if h.Kind != envelope.KindMeta || h.MailboxID != mbx || h.FileID != id {
		return nil, fmt.Errorf("%w: metadata header", ErrMismatch)
	}
	e, err := ch.usable(h.Epoch)
	if err != nil {
		return nil, err
	}
	if f.Suite != e.Suite {
		return nil, envelope.ErrSuite
	}
	if f.Trailer == nil {
		return nil, fmt.Errorf("%w: metadata without signature", ErrSigner)
	}
	var pub ed25519.PublicKey
	ingest := false
	var ik ingestKey
	// signer and gen of a user signature; taken: by a revoked generation,
	// accepted through the check record.
	var signer store.ID
	var gen uint32
	userSigned, taken := false, false
	switch ref := f.Trailer.Signer; {
	case ref.Type == envelope.SignerIngest && ref.ID == ([16]byte{}):
		if h.Version != 1 {
			return nil, fmt.Errorf("%w: ingest signature on metadata version %d", ErrSigner, h.Version)
		}
		ik, err = c.ingestKeyFor(ref.Gen)
		if err != nil {
			return nil, err
		}
		pub, ingest = ik.pub, true
	case ref.Type == envelope.SignerUser:
		if h.Version < 2 {
			return nil, fmt.Errorf("%w: user signature on metadata version %d", ErrSigner, h.Version)
		}
		if _, ok := e.Member(store.ID(ref.ID)); !ok {
			return nil, fmt.Errorf("%w: metadata signed by a user who is not a user member of epoch %d", ErrSigner, e.Number)
		}
		signer, gen, userSigned = store.ID(ref.ID), ref.Gen, true
		pub, err = c.userKey(signer, gen, nil)
		if errors.Is(err, ErrRevoked) {
			// A file outside the log (2.2 rule 4): only through this
			// client's check record from before the revocation.
			if !c.checkedBefore(mbx, metaMemo(id), data, signer, gen) {
				return nil, fmt.Errorf("%w: %w", errNotChecked, err)
			}
			pub, err = c.revokedKey(signer, gen)
			taken = true
		}
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%w: metadata signer", ErrSigner)
	}
	k, err := c.keysFor(ch, e)
	if err != nil {
		return nil, err
	}
	plain, err := f.Decrypt(envelope.RecipientKey{Type: envelope.RecipientEpochMeta, ID: mbx, Gen: e.Number, PrivateKey: k.Meta})
	if err != nil {
		return nil, err
	}
	m, err := store.DecodeMailMeta(plain)
	keys.Wipe(plain)
	if err != nil {
		return nil, err
	}
	// Nothing of m is used before the signature over it is verified.
	extra, err := m.SignedExtra(mbx, e.Number)
	if err != nil {
		return nil, err
	}
	if err := f.VerifySignature(pub, extra); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSigner, err)
	}
	if m.MailID != id || m.Folder != folder || m.Received != h.Created || m.Version != h.Version {
		return nil, fmt.Errorf("%w: metadata fields", ErrMismatch)
	}
	if ingest && m.Received < ik.validFrom {
		return nil, fmt.Errorf("%w: ingest key not yet valid at receipt", ErrPlatform)
	}
	if ingest && ik.revokedFor(c.lg.v, m.Received) {
		return nil, fmt.Errorf("%w: %w: ingest generation %d revoked by the pin at receipt", ErrPlatformRevoked, translog.ErrRevoked, f.Trailer.Signer.Gen)
	}
	if ingest && ik.superseded && m.Received >= ik.until {
		return nil, fmt.Errorf("%w: %w: ingest key superseded by the next generation at receipt", ErrPlatform, translog.ErrMismatch)
	}
	if !ingest {
		if err := c.checkReceivedCovered(m.Received); err != nil {
			return nil, err
		}
	}
	if err := c.checkEpochRule(ch, e, m.Received); err != nil {
		return nil, err
	}
	for _, a := range m.Recipients {
		// The address assigned to this mailbox at receipt according to
		// the log (2.3, "stilles Umleiten"); the error never names the
		// address.
		check := func(l translog.Log) error { return l.CheckAddress(a, mbx, m.Received) }
		err := c.logged(check)
		if addressRefused(err) && !c.addrRefreshed {
			// An assignment logged after the reference head is not
			// visible to CheckAddress (it answers from the audit index):
			// one Refresh per operation, then the answer is final. That
			// holds for an assignment in force that the log refuses
			// (ErrOrder, ErrRevoked) as well: a newer one may replace it.
			c.addrRefreshed = true
			if rerr := c.refreshLog(); rerr != nil {
				return nil, rerr
			}
			err = c.logged(check)
		}
		if err := addressErr(err); err != nil {
			return nil, err
		}
	}
	mail := &Mail{ID: id, Epoch: e.Number, Meta: m, file: sha256.Sum256(data)}
	if err := c.noteVersion(mbx, e.Number, m, mail.file); err != nil {
		return nil, err
	}
	switch {
	case taken && !c.noTakeover:
		// Checked before the revocation: signed again by this user
		// (2.2 rule 4 "Übernahme durch andere Mitglieder").
		return c.resignMeta(ch, e, folder, mail)
	case userSigned && !taken:
		c.noteCheckedLater(mbx, metaMemo(id), data, signer, gen)
	}
	return mail, nil
}

// ErrAddressSuperseded: the address assignment in force at receipt is by
// an admin generation that admin-<g+1>.cert had superseded at the
// assignment's valid_from (D93 (3), translog Log.CheckAddress, ErrOrder).
// It wraps ErrAddress; the fixed cause of a warning is "Zuordnung einer
// abgelösten Admin-Generation" (warnCause).
var ErrAddressSuperseded = fmt.Errorf("%w: assignment of a superseded admin generation", ErrAddress)

// addressRefused reports whether err of CheckAddress refuses the
// assignment (not found, another mailbox, or refused by the rules of the
// log: ErrOrder, which translog.ErrRevoked wraps), so that one refresh
// may change the answer.
func addressRefused(err error) bool {
	return errors.Is(err, translog.ErrNotInLog) || errors.Is(err, translog.ErrMismatch) || errors.Is(err, translog.ErrOrder)
}

// addressErr maps an error of CheckAddress to the error of checkMeta,
// all checkable with errors.Is and each with a fixed cause (warnCause):
// one of a superseded admin generation (translog.ErrOrder, D93 (3)) is
// ErrAddressSuperseded; none in force or one for another mailbox is
// ErrAddress ("Adresse nicht zugeordnet"). Other errors (the log cannot
// answer) pass unchanged.
//
// The branch for translog.ErrRevoked (ErrAddress and ErrPlatformRevoked,
// "Generation widerrufen") is defensive and not reached today:
// CheckAddress never answers it, because an assignment that pin field 7
// makes invalid at its log index is no valid entry of the audited tree
// (translog RevokedCertAtIndex) and the answer is translog.ErrNotInLog
// or the older assignment in force. It keeps the fixed cause should the
// log ever name the revocation.
func addressErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, translog.ErrRevoked):
		return fmt.Errorf("%w: %w: %w", ErrAddress, ErrPlatformRevoked, err)
	case errors.Is(err, translog.ErrOrder):
		return fmt.Errorf("%w: %w", ErrAddressSuperseded, err)
	case errors.Is(err, translog.ErrNotInLog), errors.Is(err, translog.ErrMismatch):
		return fmt.Errorf("%w: %w", ErrAddress, err)
	}
	return err
}

// noteVersion applies the rules against replay (section 7) to checked
// metadata m of epoch n in the metadata file with SHA-256 file and notes
// them in the state in memory: the version must not be older than the
// highest seen, epoch, receipt time (created) and mail hash must equal
// those remembered for the mail, and the highest version seen must be the
// file remembered for it (task 09b: the same version with other content
// is ErrMetaChanged). A higher version, the first memo and a new file
// hash set c.dirty; saveSeen writes them.
func (c *Client) noteVersion(mbx store.ID, n uint32, m *store.MailMeta, file [32]byte) error {
	ms := c.mailboxState(mbx)
	key := m.MailID.String()
	seen := ms.Versions[key]
	if m.Version < seen {
		return fmt.Errorf("%w: version %d, seen %d", ErrReplay, m.Version, seen)
	}
	hash := hex.EncodeToString(m.MailHash[:])
	fileHash := hex.EncodeToString(file[:])
	if ms.Mails == nil {
		ms.Mails = map[string]*mailMemo{}
	}
	memo := ms.Mails[key]
	switch {
	case memo != nil && memo.MailHash == "":
		// Made by Index of tasks 09d to 09f (IndexedMarker,
		// IndexedTerms) before any metadata were checked: nothing of the
		// mail is remembered yet. Index makes none since task 09g, but a
		// state file may hold one.
		memo.Epoch, memo.Received, memo.MailHash = n, m.Received, hash
		c.dirty = true
	case memo != nil:
		if memo.Epoch != 0 && memo.Epoch != n || memo.Received != m.Received || memo.MailHash != hash {
			return fmt.Errorf("%w: version %d", ErrMetaChanged, m.Version)
		}
		if memo.FileHash != "" && memo.FileVersion == m.Version && memo.FileHash != fileHash {
			return fmt.Errorf("%w: version %d with another file", ErrMetaChanged, m.Version)
		}
	default:
		memo = &mailMemo{Epoch: n, Received: m.Received, MailHash: hash}
		ms.Mails[key] = memo
		c.dirty = true
	}
	if m.Version > seen {
		ms.Versions[key] = m.Version
		c.dirty = true
	}
	if m.Version >= memo.FileVersion && (memo.FileVersion != m.Version || memo.FileHash != fileHash) {
		memo.FileVersion, memo.FileHash = m.Version, fileHash
		c.dirty = true
	}
	return nil
}

// saveSeen saves the versions and memos noted since the last save, once
// per operation (task 09, addendum: List used to write state.json with
// fsync for every new mail version, so the first List grew with the
// square of the number of mails).
//
// The rule, fail closed: an operation returns nothing that depends on a
// version it noted before that version is saved; if saving fails, the
// operation returns only the error. The noted values stay in memory and
// keep counting as seen (they never decrease, so a replay within the same
// process is still rejected), and the next successful save writes them
// with everything else. Nothing that was saved before is ever lost,
// because state.json is always written as a whole and atomically.
func (c *Client) saveSeen() error {
	if !c.dirty {
		return nil
	}
	if err := c.save(); err != nil {
		return err
	}
	c.dirty = false
	return nil
}

// List returns the checked metadata of the mails in a folder (the inbox
// if folder is zero), sorted by receipt. Mails that fail a check are not
// listed; a warning names each.
func (c *Client) List(mbx, folder store.ID) ([]*Mail, error) {
	if err := c.open(); err != nil {
		return nil, err
	}
	ch, err := c.verifyChain(mbx)
	if err != nil {
		return nil, err
	}
	inbox, known, err := c.inbox(ch)
	if err != nil {
		return nil, err
	}
	if folder.IsZero() {
		folder = inbox
	}
	// Mails in folder directories that folders.gml does not name would
	// never be listed: say so.
	dirs, err := c.st.ListFolders(mbx)
	if err != nil {
		return nil, err
	}
	for _, d := range dirs {
		found := false
		for _, f := range known {
			found = found || f.ID == d
		}
		if !found {
			c.warn("WARNUNG: Ordner %s von %s steht nicht in folders.gml; seine Mails werden nicht angezeigt.", d, mbx)
		}
	}
	ids, err := c.st.ListMails(mbx, folder)
	if err != nil {
		return nil, err
	}
	var out []*Mail
	for _, id := range ids {
		m, err := c.checkMeta(ch, folder, id)
		if err != nil {
			c.warnRejected(id, "wird nicht verarbeitet", err)
			continue
		}
		out = append(out, m)
	}
	if err := c.saveSeen(); err != nil {
		return nil, err
	}
	sortMails(out)
	return out, ch.err
}

// sortMails sorts by receipt, then by ID.
func sortMails(out []*Mail) {
	sort.Slice(out, func(i, j int) bool {
		if out[i].Meta.Received != out[j].Meta.Received {
			return out[i].Meta.Received < out[j].Meta.Received
		}
		return string(out[i].ID[:]) < string(out[j].ID[:])
	})
}

// findFolder returns the folder holding mail id.
func (c *Client) findFolder(mbx, id store.ID) (store.ID, error) {
	folders, err := c.st.ListFolders(mbx)
	if err != nil {
		return store.ID{}, err
	}
	for _, f := range folders {
		ids, err := c.st.ListMails(mbx, f)
		if err != nil {
			return store.ID{}, err
		}
		for _, x := range ids {
			if x == id {
				return f, nil
			}
		}
	}
	return store.ID{}, ErrNotFound
}

// Read returns the content of mail id (section 7, "Prüfung beim Öffnen
// einer Mail"): the metadata are checked first, then the SHA-256 of the
// whole mail file is compared with the signed value, then mailbox, epoch
// and file ID of the mail header with the metadata. Only then is the mail
// decrypted; content is returned only after its last block authenticated.
func (c *Client) Read(mbx, id store.ID) (*Mail, []byte, error) {
	if err := c.open(); err != nil {
		return nil, nil, err
	}
	ch, err := c.verifyChain(mbx)
	if err != nil {
		return nil, nil, err
	}
	folder, err := c.findFolder(mbx, id)
	if err != nil {
		return nil, nil, err
	}
	m, err := c.checkMeta(ch, folder, id)
	if err != nil {
		c.warnRejected(id, "wird nicht geöffnet", err)
		return nil, nil, err
	}
	if err := c.saveSeen(); err != nil {
		return nil, nil, err
	}
	content, _, err := c.openMail(ch, folder, m, true)
	if err != nil {
		return nil, nil, err
	}
	return m, content, nil
}

// openMail returns the content of mail m in folder of the verified chain
// ch, whose metadata checkMeta has accepted (section 7, "Prüfung beim
// Öffnen einer Mail"): the SHA-256 of the whole mail file is compared
// with the signed value, then mailbox, epoch and file ID of the mail
// header with the metadata; only then is the mail decrypted, and content
// is returned only after its last block authenticated. With warn, a
// failed check of the hash, the header or the decryption is warned about
// as Read does, with the mail ID and a fixed cause; an error of reading
// the file (one that is not there: store.ErrNotFound) is returned
// without a warning. Without warn nothing is warned (the caller does).
//
// checked reports whether err is the verdict of a check on the bytes of
// the mail file, which the signed hash fixes: the hash, the format and
// header of the envelope, its suite, the decryption. A mail file larger
// than store.MaxMailFile (store.ErrTooLarge) is one as well: the limit is
// envelope.MaxFileSize, so such a file is never a valid envelope and
// never the mail the hash names, just as a file with another hash. It is
// false for any other error of reading the file (not there, not a
// regular file, an error of the system) and for an error of the epoch
// and its keys, which a later attempt may not have (unprocessedTerms).
func (c *Client) openMail(ch *chain, folder store.ID, m *Mail, warn bool) (content []byte, checked bool, err error) {
	mbx, id := ch.mailbox.ID, m.ID
	data, err := c.st.ReadMail(mbx, folder, id)
	if err != nil {
		return nil, errors.Is(err, store.ErrTooLarge), err
	}
	if sha256.Sum256(data) != m.Meta.MailHash {
		if warn {
			c.warn("WARNUNG: Mail %s weicht von ihren signierten Metadaten ab und wird nicht geöffnet.", id)
		}
		return nil, true, ErrMailHash
	}
	f, err := envelope.Parse(data)
	if err != nil {
		return nil, true, err
	}
	h := f.Header
	if h.Kind != envelope.KindMail || h.MailboxID != mbx || h.Epoch != m.Epoch || h.FileID != id || f.Trailer != nil {
		if warn {
			c.warn("WARNUNG: Kopf der Mail %s passt nicht zu den Metadaten.", id)
		}
		return nil, true, ErrMismatch
	}
	e, err := ch.usable(m.Epoch)
	if err != nil {
		return nil, false, err
	}
	if f.Suite != e.Suite {
		return nil, true, envelope.ErrSuite
	}
	k, err := c.keysFor(ch, e)
	if err != nil {
		return nil, false, err
	}
	content, err = f.Decrypt(envelope.RecipientKey{Type: envelope.RecipientEpochContent, ID: mbx, Gen: e.Number, PrivateKey: k.Content})
	if err != nil {
		if warn {
			c.warn("WARNUNG: Mail %s lässt sich nicht entschlüsseln: %s.", id, warnCause(err))
		}
		return nil, true, err
	}
	return content, false, nil
}

// warnRejected warns about a mail that failed a check. A mail for a
// replaced or discarded epoch is shown as not deliverable, to be requested
// again (K8). The warning names only the mail ID and a fixed cause
// (warnCause), never content or the text of the error.
func (c *Client) warnRejected(id store.ID, what string, err error) {
	if errors.Is(err, ErrStaleEpoch) || errors.Is(err, ErrDiscardedEpoch) {
		c.warn("WARNUNG: Mail %s %s: nicht zustellbar, bitte erneut anfordern (%s).", id, what, warnCause(err))
		return
	}
	c.warn("WARNUNG: Mail %s %s: %s.", id, what, warnCause(err))
}

// OpenPending opens a term list or marker pending/<n>/<file>.gml (5.2
// step 3, 5.4): signed by a certified ingest key, kind pending, mailbox,
// epoch and file ID as named by its location, epoch in the verified
// chain and not discarded, and the epoch rule of 2.4 (checkEpochRule) for
// its creation time, which the server sets to the receipt of the mails
// it covers. Index and Search process pending/ with the same checks.
func (c *Client) OpenPending(mbx store.ID, epoch uint32, file store.ID) (*store.Pending, error) {
	if err := c.open(); err != nil {
		return nil, err
	}
	ch, err := c.verifyChain(mbx)
	if err != nil {
		return nil, err
	}
	e, err := ch.usable(epoch)
	if err != nil {
		c.warn("WARNUNG: Begriffsliste %s wird nicht verarbeitet: %s.", file, warnCause(err))
		return nil, err
	}
	return c.openPending(ch, e, file)
}

// openPending is OpenPending for epoch e of the verified chain ch.
func (c *Client) openPending(ch *chain, e *store.Epoch, file store.ID) (*store.Pending, error) {
	mbx, epoch := ch.mailbox.ID, e.Number
	data, err := c.st.ReadPending(mbx, epoch, file)
	if err != nil {
		return nil, err
	}
	k, err := c.keysFor(ch, e)
	if err != nil {
		return nil, err
	}
	var ik ingestKey
	f, plain, err := envelope.Open(data, envelope.OpenOptions{
		ExpectedSuite: e.Suite,
		Key:           envelope.RecipientKey{Type: envelope.RecipientEpochMeta, ID: mbx, Gen: epoch, PrivateKey: k.Meta},
		ResolveSigner: func(ref envelope.SignerRef) (ed25519.PublicKey, error) {
			if ref.Type != envelope.SignerIngest || ref.ID != ([16]byte{}) {
				return nil, ErrSigner
			}
			var err error
			ik, err = c.ingestKeyFor(ref.Gen)
			return ik.pub, err
		},
	})
	if err != nil {
		c.warn("WARNUNG: Begriffsliste %s wird nicht verarbeitet: %s.", file, warnCause(err))
		return nil, signerErr(err)
	}
	defer keys.Wipe(plain)
	reject := func(err error) (*store.Pending, error) {
		c.warn("WARNUNG: Begriffsliste %s wird nicht verarbeitet: %s.", file, warnCause(err))
		return nil, err
	}
	if f.Header.Kind != envelope.KindPending || f.Header.MailboxID != mbx || f.Header.Epoch != epoch || f.Header.FileID != file {
		return reject(ErrMismatch)
	}
	if f.Header.Created < ik.validFrom {
		return reject(fmt.Errorf("%w: ingest key not yet valid", ErrPlatform))
	}
	if ik.revokedFor(c.lg.v, f.Header.Created) {
		return reject(fmt.Errorf("%w: %w: ingest generation %d revoked by the pin", ErrPlatformRevoked, translog.ErrRevoked, f.Trailer.Signer.Gen))
	}
	if ik.superseded && f.Header.Created >= ik.until {
		return reject(fmt.Errorf("%w: %w: ingest key superseded by the next generation", ErrPlatform, translog.ErrMismatch))
	}
	if err := c.checkEpochRule(ch, e, f.Header.Created); err != nil {
		return reject(err)
	}
	p, err := store.DecodePending(plain)
	if err != nil {
		return reject(err)
	}
	if p.MailboxID != mbx || p.Epoch != epoch {
		return reject(ErrMismatch)
	}
	return p, nil
}
