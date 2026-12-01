package ceremony

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/shamir"
)

// fixedShares returns the words of the three shares of a 2-of-3 split of
// a fixed secret with fixed randomness, so that a check on them gives the
// same result in every run (task 42A).
func fixedShares(t testing.TB) [][]string {
	t.Helper()
	secret := sha256.Sum256([]byte("task 42A secret"))
	r1 := sha256.Sum256([]byte("task 42A randomness 1"))
	r2 := sha256.Sum256([]byte("task 42A randomness 2"))
	shares, err := shamir.Split(secret[:], 2, 3, bytes.NewReader(append(r1[:], r2[:]...)))
	if err != nil {
		t.Fatal(err)
	}
	out := make([][]string, len(shares))
	for n, s := range shares {
		out[n] = s.Words()
	}
	return out
}

// TestShareFromWordsFixed completes TestShareFromWordsRejects of
// internal/shamir, a package of phase 0 left unchanged (list after M1
// no. 121, task 42A). There, the swapped words and the changed word are
// checked on a random split, so that in about one run of 2^32 each case
// would keep the 32-bit checksum and fail; the other changed words are
// checked only for some error. Here, on share 1 of a fixed split
// (fixedShares), whose result does not vary between runs,
// shamir.ShareFromWords reports shamir.ErrChecksum and no share for
// "abandon", "ability" and "zoo" (the words there) in place of every word,
// every swap of two neighbouring words (there, word 1 with the first later
// word that differs), and word 30 with one or both of its two zero bits
// set and its checksum bits right, which only the check of those bits
// rejects (there, no case).
func TestShareFromWordsFixed(t *testing.T) {
	list := keys.Wordlist()
	good := fixedShares(t)[0]
	// rejected fails unless ShareFromWords reports ErrChecksum and no
	// share for ws; what describes ws.
	rejected := func(what string, ws []string) {
		t.Helper()
		s, err := shamir.ShareFromWords(ws)
		if !errors.Is(err, shamir.ErrChecksum) || s != nil {
			t.Fatalf("%s: share %v, error %v, want %v", what, s != nil, err, shamir.ErrChecksum)
		}
	}
	if s, err := shamir.ShareFromWords(good); err != nil || !slices.Equal(s.Words(), good) {
		t.Fatalf("fixed share: %v", err)
	}
	ws := slices.Clone(good)
	for i := range good {
		for _, w := range []string{"abandon", "ability", "zoo"} {
			if w != good[i] {
				ws[i] = w
				rejected(fmt.Sprintf("%q in place of word %d %q", w, i+1, good[i]), ws)
			}
		}
		ws[i] = good[i]
	}
	for i := 0; i+1 < len(good); i++ {
		if good[i] == good[i+1] {
			t.Fatalf("words %d and %d equal: %q", i+1, i+2, good[i])
		}
		ws[i], ws[i+1] = ws[i+1], ws[i]
		rejected(fmt.Sprintf("words %d and %d swapped", i+1, i+2), ws)
		ws[i], ws[i+1] = ws[i+1], ws[i]
	}
	// Word 30 is bits 319 to 329: the last 9 bits of the checksum and
	// the two zero bits.
	last, ok := keys.LookupWord(good[shamir.ShareWords-1])
	if !ok || last&3 != 0 {
		t.Fatalf("word 30 %q, index %d", good[shamir.ShareWords-1], last)
	}
	for z := 1; z <= 3; z++ {
		ws[shamir.ShareWords-1] = list[last|z]
		rejected(fmt.Sprintf("zero bits of word 30 set to %d", z), ws)
	}
}
