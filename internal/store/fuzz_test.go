package store

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/tim-riep/go-mail/internal/envelope"
	"github.com/tim-riep/go-mail/internal/keys"
)

// roundTrip decodes with one decoder of store and encodes the result
// again.
type roundTrip func(in []byte) ([]byte, error)

func encodeAfter[T any](decode func([]byte) (T, error), encode func(T) ([]byte, error)) roundTrip {
	return func(in []byte) ([]byte, error) {
		v, err := decode(in)
		if err != nil {
			return nil, err
		}
		return encode(v)
	}
}

// FuzzDecodeRecords feeds every record decoder of store. The first byte
// selects the decoder. Nothing may panic, and every accepted input must
// encode back to exactly the same bytes (3.6 rule 6).
func FuzzDecodeRecords(f *testing.F) {
	tu := newTestUser(f, 1, 2)
	idPub := tu.identity.Public().(ed25519.PublicKey)
	k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	decoders := []roundTrip{
		encodeAfter(DecodeUser, (*User).Encode),
		encodeAfter(DecodeMailbox, (*Mailbox).Encode),
		encodeAfter(DecodeEpoch, func(e *Epoch) ([]byte, error) {
			e.VerifySignature(idPub)
			out, err := e.Encode()
			NewChain().Add(e, out)
			return out, err
		}),
		encodeAfter(func(b []byte) (*EpochKeys, error) { return DecodeEpochKeys(b, envelope.Suite1) }, (*EpochKeys).Encode),
		encodeAfter(DecodeMailMeta, func(m *MailMeta) ([]byte, error) {
			m.SignedExtra(ID{1}, 1)
			return m.Encode()
		}),
		encodeAfter(DecodePending, (*Pending).Encode),
		encodeAfter(DecodeEpochNote, (*EpochNote).Encode),
		encodeAfter(DecodeJournal, EncodeJournal),
		func(in []byte) ([]byte, error) {
			role, gen, priv, err := DecodePlatformKey(in)
			if err != nil {
				return nil, err
			}
			return EncodePlatformKey(role, gen, priv)
		},
		encodeAfter(DecodePlatformPin, (*PlatformPin).Encode),
		encodeAfter(DecodeAddressAssignment, (*AddressAssignment).Encode),
		encodeAfter(func(b []byte) (*FolderList, error) { return DecodeFolders(ID{1}, 1, b) }, (*FolderList).Encode),
		encodeAfter(DecodeWrapAccept, func(a *WrapAccept) ([]byte, error) {
			a.Verify(idPub)
			return a.Encode()
		}),
		encodeAfter(DecodeCheckpoint, func(c *Checkpoint) ([]byte, error) {
			c.Verify(idPub)
			return c.Encode()
		}),
		encodeAfter(func(b []byte) (*IndexSegment, error) { return DecodeIndexSegment(ID{1}, 2, b) }, EncodeIndexSegment),
		// Task 59: the hybrid forms (appended, so that the selector
		// bytes of the decoders above stay the same).
		encodeAfter(func(b []byte) (*EpochKeys, error) { return DecodeEpochKeys(b, envelope.Suite2) }, (*EpochKeys).Encode),
		func(in []byte) ([]byte, error) {
			role, gen, priv, err := DecodeHybridPlatformKey(in)
			if err != nil {
				return nil, err
			}
			return EncodeHybridPlatformKey(role, gen, priv)
		},
		encodeAfter(DecodeRecoveryPub, (*RecoveryPub).Encode),
	}

	// Seed corpus: one valid record per decoder, and variants.
	seeds := make([][][]byte, len(decoders))
	add := func(i int, data []byte) { seeds[i] = append(seeds[i], data) }
	must := func(data []byte, err error) []byte {
		if err != nil {
			f.Fatal(err)
		}
		return data
	}
	add(0, must(tu.user.Encode()))
	add(1, must((&Mailbox{ID: ID{1}, Epoch: 2, Inbox: ID{2}}).Encode()))
	_, ed := newTestEpoch(f, tu, ID{9}, 1, 5, nil)
	_, ed2 := newTestEpoch(f, tu, ID{9}, 2, 6, ed)
	e3 := unsignedEpoch(f, tu, ID{9}, 3, 5, ReasonMemberRemoved, ed2)
	e3.Discards = []uint32{2}
	e3.Members = append(e3.Members, Member{MemberRecovery, ID{7}, 1}, Member{MemberDelegate, ID{8}, 1})
	_, ed3 := signEpoch(f, tu, e3)
	add(2, ed)
	add(2, ed2)
	add(2, ed3)
	add(3, must((&EpochKeys{MailboxID: ID{9}, Epoch: 1, Content: x25519(f, 1), Meta: x25519(f, 2), Index: [32]byte{3}}).Encode()))
	add(4, must(testMeta().Encode()))
	add(5, must((&Pending{MailboxID: ID{1}, Epoch: 2, Entries: []PendingEntry{{MailID: ID{3}, Unprocessed: true}, {MailID: ID{4}, Terms: []string{"a", "b"}}}}).Encode()))
	add(6, must((&EpochNote{MailboxID: ID{1}, Epoch: 1, Count: 1}).Encode()))
	add(7, must(EncodeJournal([]Move{{"spool/a", "mailboxes/b"}})))
	add(8, must(EncodePlatformKey(KeyRoleAdmin, 1, k)))
	add(9, must(testPin(k.Public().(ed25519.PublicKey)).Encode()))
	add(9, must(testRevokedPin().Encode()))
	a := &AddressAssignment{Address: "a@b.c", MailboxID: ID{1}, ValidFrom: 1, AdminGen: 1}
	a.Sign(k)
	add(10, must(a.Encode()))
	add(11, must((&FolderList{MailboxID: ID{1}, Epoch: 1, Name: "Büro", Folders: []Folder{{ID{2}, "INBOX"}, {ID{3}, "Archiv"}}}).Encode()))
	add(12, must(testAccept(f, tu).Encode()))
	add(13, must(testCheckpoint(f, tu, ID{5}).Encode()))
	add(14, must(EncodeIndexSegment(&IndexSegment{MailboxID: ID{1}, Epoch: 2, Postings: []Posting{
		{Mark: mark(0), MailIDs: mailIDs(3, 0)}, {Mark: mark(1), MailIDs: mailIDs(1, 9)}}})))
	// Hybrid seeds (task 59).
	hu := newHybridUser(f, 2, 2)
	add(0, must(hu.user.Encode()))
	_, h1 := signEpoch2(f, hu, unsignedEpoch2(f, hu, ID{9}, 1, 5, ReasonRegular, nil))
	add(2, h1)
	add(15, must((&EpochKeys{MailboxID: ID{9}, Epoch: 1, ContentHybrid: hybridKEM(f, 1), MetaHybrid: hybridKEM(f, 2), Index: [32]byte{3}}).Encode()))
	add(15, seeds[3][0])
	add(3, seeds[15][0])
	add(16, must(EncodeHybridPlatformKey(KeyRoleAdmin, 1, &keys.HybridPrivateKey{Ed25519: k, MLDSA: hu.root.MLDSA})))
	add(8, seeds[16][0])
	add(16, seeds[8][0])
	add(17, must(testRecoveryPub(f, 1).Encode()))
	ha := &WrapAccept{MailboxID: ID{1}, Epoch: 2, UserID: hu.user.ID, WrapHash: [32]byte{3}, UserGen: 2}
	ha.SignHybrid(hu.identity)
	add(12, must(ha.Encode()))
	hc := &Checkpoint{UserID: hu.user.ID, DeviceID: ID{5}, Origin: "o", Size: 3, RootHash: [32]byte{1}, HeadTime: 9, UserGen: 2}
	hc.SignHybrid(hu.identity)
	add(13, must(hc.Encode()))
	ha2 := &AddressAssignment{Address: "a@b.c", MailboxID: ID{1}, ValidFrom: 1, AdminGen: 1}
	ha2.SignHybrid(&keys.HybridPrivateKey{Ed25519: k, MLDSA: hu.root.MLDSA})
	add(10, must(ha2.Encode()))
	for i, list := range seeds {
		for _, s := range list {
			f.Add(append([]byte{byte(i)}, s...))
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 {
			return
		}
		sel := int(data[0]) % len(decoders)
		in := data[1:]
		out, err := decoders[sel](in)
		if err != nil {
			return
		}
		if !bytes.Equal(out, in) {
			t.Fatalf("decoder %d accepted input that does not re-encode identically", sel)
		}
	})
}
