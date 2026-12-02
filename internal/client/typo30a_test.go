package client_test

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/shamir"
)

// Typing errors with a checksum mismatch (task 30A). The checksum of a
// seed has 8 bits: a fixed wrong word keeps it for about one seed in 256,
// and a test expecting keys.ErrChecksum then gets a seed of nobody. A
// copied neighbour changes nothing when both words are equal (about one
// share in 2048). The helpers pick a word for which the checksum is shown
// to fail.

// seedTypo returns a copy of words with word i replaced by the first word
// of the list, other than words[i], for which keys.SeedFromWords reports
// keys.ErrChecksum.
func seedTypo(t testing.TB, words []string, i int) []string {
	t.Helper()
	typo := append([]string(nil), words...)
	for _, w := range keys.Wordlist() {
		if w == words[i] {
			continue
		}
		typo[i] = w
		if _, err := keys.SeedFromWords(typo); errors.Is(err, keys.ErrChecksum) {
			return typo
		}
	}
	t.Fatalf("no word breaks the checksum at word %d", i+1)
	return nil
}

// shareTypo is seedTypo for the words of a share: shamir.ShareFromWords
// reports shamir.ErrChecksum for the result.
func shareTypo(t testing.TB, words []string, i int) []string {
	t.Helper()
	typo := append([]string(nil), words...)
	for _, w := range keys.Wordlist() {
		if w == words[i] {
			continue
		}
		typo[i] = w
		if _, err := shamir.ShareFromWords(typo); errors.Is(err, shamir.ErrChecksum) {
			return typo
		}
	}
	t.Fatalf("no word breaks the checksum at word %d", i+1)
	return nil
}

// onlyAt fails unless got differs from want exactly at position i.
func onlyAt(t *testing.T, got, want []string, i int) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%d words, want %d", len(got), len(want))
	}
	for j := range want {
		if (got[j] != want[j]) != (j == i) {
			t.Fatalf("word %d: %q, was %q", j+1, got[j], want[j])
		}
	}
}

// TestSeedTypo: seedTypo breaks the checksum for many seeds, among them
// seeds for which word 6 in place of word 5 (the old choice of
// TestDeviceLostWrongSeed) keeps it, and seeds for which the first word
// of the list ("abandon", index 0) in place of word 5 keeps it, which a
// helper taking the first other word unchecked would choose; and, for
// every word of the list and for every distance in the list, seeds for
// which that word, or the word that many places after word 5, keeps it
// (seedTypoEveryWord).
func TestSeedTypo(t *testing.T) {
	// Fixed seeds; the words are only built for the first ones and for
	// those where one of the two choices keeps the checksum, found on the
	// bytes: word 5 is bits 44 to 54 of the seed, word 6 bits 55 to 65,
	// and the checksum is the first byte of SHA-256 over the seed.
	const seeds, first = 4096, 32
	var keptSeeds, keptFirst int
	var checks []seedCheck
	for n := uint32(0); n < seeds; n++ {
		var s keys.Seed
		h := sha256.Sum256(binary.BigEndian.AppendUint32([]byte("task 30A seed "), n))
		copy(s[:], h[:])
		sum := sha256.Sum256(s[:])
		moved, zero := s, s
		for k := 0; k < 11; k++ {
			from, to := 55+k, 44+k
			moved[to/8] &^= 1 << (7 - to%8)
			moved[to/8] |= (s[from/8] >> (7 - from%8) & 1) << (7 - to%8)
			zero[to/8] &^= 1 << (7 - to%8)
		}
		keeps := sha256.Sum256(moved[:])[0] == sum[0]
		if zero != s && sha256.Sum256(zero[:])[0] == sum[0] {
			keptFirst++
		} else if n >= first && !keeps {
			continue
		}
		words, err := s.Words()
		if err != nil {
			t.Fatal(err)
		}
		old := append([]string(nil), words...)
		old[4] = words[5]
		if keeps && words[4] != words[5] {
			keptSeeds++
		}
		checks = append(checks, seedCheck{fmt.Sprintf("seed %d", n), words, old, keeps})
	}
	// The seeds are fixed: this count does not vary between runs. Without
	// such seeds the loop would not tell the helper from the old choice
	// or from an unchecked one.
	if keptSeeds == 0 || keptFirst == 0 {
		t.Fatalf("of %d seeds, word 6 keeps the checksum of %d, the first word of the list of %d", seeds, keptSeeds, keptFirst)
	}
	t.Logf("%d of %d seeds checked; the checksum is kept by word 6 in %d, by the first word of the list in %d", len(checks), seeds, keptSeeds, keptFirst)
	checkSeeds(t, "fixed", checks)

	seedTypoEveryWord(t)
}

// seedCheck is a seed for TestSeedTypo: seedTypo must break the checksum
// of words at word 5, and other (another word 5) must keep it exactly
// when keeps is set.
type seedCheck struct {
	name         string
	words, other []string
	keeps        bool
}

// checkSeeds checks the seeds in parallel subtests of t, a block of seeds
// each (task 43A). The checks are what takes the time (keys.SeedFromWords
// looks up each word in constant time over the whole list, slow under the
// race detector); the seeds are chosen before, in t, and do not vary
// between runs.
//
// A cleanup of t checks that each seed of checks was checked exactly
// once, by the subtest of its own block (task 45B): a subtest counts the
// seeds it checked by their place in checks, found from the element it
// read, not from its block, so subtests that share one block (a part
// declared outside the loop) fail here. A block whose subtest did not
// start counts only where -test.run names subtests or -test.skip is set,
// which may leave the subtest out; otherwise every block must start.
// After a failed subtest, which stops its block, the cleanup says
// nothing more.
func checkSeeds(t *testing.T, name string, checks []seedCheck) {
	const block = 32
	at := make(map[*seedCheck]int, len(checks))
	for i := range checks {
		at[&checks[i]] = i
	}
	checked := make([]atomic.Int32, len(checks))
	started := make([]atomic.Bool, (len(checks)+block-1)/block)
	var failed atomic.Bool
	t.Cleanup(func() {
		if failed.Load() {
			return
		}
		run, skip := flag.Lookup("test.run").Value.String(), flag.Lookup("test.skip").Value.String()
		filtered := strings.Contains(run, "/") || skip != ""
		bad, first := 0, -1
		for i := range checked {
			if checked[i].Load() != 1 && (started[i/block].Load() || !filtered) {
				bad++
				if first < 0 {
					first = i
				}
			}
		}
		if bad > 0 {
			t.Errorf("%s: %d of %d seeds not checked exactly once; %s (block %d) checked %d times",
				name, bad, len(checks), checks[first].name, first/block+1, checked[first].Load())
		}
	})
	for lo := 0; lo < len(checks); lo += block {
		part := checks[lo:min(lo+block, len(checks))]
		t.Run(fmt.Sprintf("%s %d", name, lo/block+1), func(t *testing.T) {
			t.Parallel()
			started[lo/block].Store(true)
			defer func() {
				if t.Failed() {
					failed.Store(true)
				}
			}()
			for k := range part {
				c := &part[k]
				if _, err := keys.SeedFromWords(c.other); (err == nil) != c.keeps {
					t.Fatalf("%s, %q in place of %q: %v, want the checksum kept %v", c.name, c.other[4], c.words[4], err, c.keeps)
				}
				typo := seedTypo(t, c.words, 4)
				onlyAt(t, typo, c.words, 4)
				if _, err := keys.SeedFromWords(typo); !errors.Is(err, keys.ErrChecksum) {
					t.Fatalf("%s, %q in place of %q: %v", c.name, typo[4], c.words[4], err)
				}
				i, ok := at[c]
				if !ok {
					t.Fatalf("%s: not an element of the checks", c.name)
				}
				checked[i].Add(1)
			}
		})
	}
}

// seedTypoEveryWord: for every word of the list, seedTypo breaks the
// checksum of a seed for which that word in place of word 5 keeps it, so
// a helper taking any fixed word unchecked ("zoo" as well as "abandon")
// fails here (task 33C). The seeds are bases with word 5 set to a value
// v. For one base, the values whose seeds have the same first byte of
// SHA-256 (a class) keep the checksum of each other: a seed with word 5
// from a class shows every other word of the class. Classes of 32 bases
// are chosen greedily, larger gains first, and word 5 is taken from a
// word already shown where the class has one; 262 seeds show all 2048
// words. The bases are fixed, so the choice does not vary between runs.
//
// Then, for every distance d from 1 to 2047, seedTypo breaks the checksum
// of a seed for which the word of the list d places after word 5 (mod
// 2048) keeps it, so a helper taking a fixed distance in the list
// unchecked (the word before, d = 2047, as well as the word after) fails
// here (task 43A). A seed with word 5 at a value of a class shows the
// distances to the other values of the class. The seeds above show 1605
// distances; 89 more, chosen the same way from the same classes with any
// value of the class as word 5, show the other 442.
func seedTypoEveryWord(t *testing.T) {
	type class struct {
		base   keys.Seed
		values []int
	}
	list := keys.Wordlist()
	var classes []class
	for n := uint32(0); n < 32; n++ {
		var base keys.Seed
		h := sha256.Sum256(binary.BigEndian.AppendUint32([]byte("task 33C seed "), n))
		copy(base[:], h[:])
		var byFirst [256][]int
		for v := range list {
			s := base
			setSeedWord(&s, 4, v)
			first := sha256.Sum256(s[:])[0]
			byFirst[first] = append(byFirst[first], v)
		}
		for _, vs := range byFirst {
			if len(vs) >= 2 {
				classes = append(classes, class{base, vs})
			}
		}
	}
	sort.SliceStable(classes, func(a, b int) bool { return len(classes[a].values) > len(classes[b].values) })
	// shown[v]: the word v in place of word 5 keeps the checksum of a seed
	// checked; distance[d]: the word d places after word 5 does (d = 0 is
	// no typo).
	shown := make([]bool, len(list))
	distance := make([]bool, len(list))
	distance[0] = true
	// check adds the seed of class c with word 5 at value at; v is a value
	// whose word in place of word 5 keeps the checksum.
	var checks []seedCheck
	check := func(c class, at, v int) {
		s := c.base
		setSeedWord(&s, 4, at)
		words := seedWords(list, s)
		if len(checks) == 0 {
			if ws, err := s.Words(); err != nil || !slices.Equal(ws, words) {
				t.Fatalf("words of the seed: %v, differ from Seed.Words", err)
			}
		}
		// What the bytes say, checked with keys.SeedFromWords: a word of
		// the class in place of word 5 keeps the checksum.
		kept := append([]string(nil), words...)
		kept[4] = list[v]
		checks = append(checks, seedCheck{fmt.Sprintf("base %x, word 5 %q", c.base[:4], words[4]), words, kept, true})
		for _, w := range c.values {
			distance[(w-at+len(list))%len(list)] = true
		}
	}
	left := len(list)
	for least := len(classes[0].values) - 1; least >= 1 && left > 0; least-- {
		for _, c := range classes {
			at := c.values[0]
			for _, v := range c.values {
				if shown[v] {
					at = v
					break
				}
			}
			var gain []int
			for _, v := range c.values {
				if v != at && !shown[v] {
					gain = append(gain, v)
				}
			}
			if len(gain) < least {
				continue
			}
			check(c, at, gain[0])
			for _, v := range gain {
				shown[v] = true
			}
			left -= len(gain)
		}
	}
	if left != 0 {
		t.Fatalf("%d words of the list keep the checksum of no seed checked", left)
	}
	words := len(checks)
	t.Logf("%d seeds checked; each word of the list in place of word 5 keeps the checksum of one of them", words)

	// The same for distances: each value of a class as word 5, in the
	// order of the classes and of the values, larger gains first.
	left = 0
	for _, ok := range distance {
		if !ok {
			left++
		}
	}
	notShown := left
	for least := len(classes[0].values) - 1; least >= 1 && left > 0; least-- {
		for _, c := range classes {
			for _, at := range c.values {
				gain := 0
				for _, v := range c.values {
					if !distance[(v-at+len(list))%len(list)] {
						gain++
					}
				}
				if gain < least {
					continue
				}
				for _, v := range c.values {
					if !distance[(v-at+len(list))%len(list)] {
						check(c, at, v)
						break
					}
				}
				left -= gain
			}
		}
	}
	for d, ok := range distance {
		if !ok {
			t.Fatalf("the word %d places after word 5 keeps the checksum of no seed checked", d)
		}
	}
	t.Logf("%d more seeds checked (the seeds above show %d of %d distances); for each distance d, the word d places after word 5 keeps the checksum of one of them", len(checks)-words, len(list)-1-notShown, len(list)-1)
	checkSeeds(t, "every word", checks[:words])
	checkSeeds(t, "every distance", checks[words:])
}

// setSeedWord sets the 11 bits of word k+1 of s to v (k below 23; word 24
// holds the checksum).
func setSeedWord(s *keys.Seed, k, v int) {
	for b := 0; b < 11; b++ {
		bit := k*11 + b
		s[bit/8] &^= 1 << (7 - bit%8)
		s[bit/8] |= byte(v>>(10-b)&1) << (7 - bit%8)
	}
}

// seedWords is Seed.Words without the lookup in constant time: the words
// of s and of the first byte of SHA-256 of s, 11 bits each.
func seedWords(list []string, s keys.Seed) []string {
	sum := sha256.Sum256(s[:])
	bits := append(s[:], sum[0])
	words := make([]string, keys.SeedWords)
	for i := range words {
		v := 0
		for b := 0; b < 11; b++ {
			bit := i*11 + b
			v = v<<1 | int(bits[bit/8]>>(7-bit%8)&1)
		}
		words[i] = list[v]
	}
	return words
}

// TestShareTypo: shareTypo breaks the checksum of a share whose words 8
// and 9 are equal, where copying word 9 to word 8 (the old choice of
// TestKeygenSharesAndRestore) changes nothing.
func TestShareTypo(t *testing.T) {
	secret := sha256.Sum256([]byte("task 30A share"))
	shares, err := shamir.Split(secret[:], 2, 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := shares[0].Bytes()
	// Words 8 and 9 are bits 77 to 98, all in y: copy word 8 to word 9.
	for k := 0; k < 11; k++ {
		from, to := 77+k, 88+k
		b[to/8] &^= 1 << (7 - to%8)
		b[to/8] |= (b[from/8] >> (7 - from%8) & 1) << (7 - to%8)
	}
	s, err := shamir.ShareFromBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	words := s.Words()
	if words[7] != words[8] {
		t.Fatalf("words 8 and 9 differ: %q %q", words[7], words[8])
	}
	old := append([]string(nil), words...)
	old[7] = old[8]
	if _, err := shamir.ShareFromWords(old); err != nil {
		t.Fatalf("old choice: %v", err)
	}
	typo := shareTypo(t, words, 7)
	onlyAt(t, typo, words, 7)
	if _, err := shamir.ShareFromWords(typo); !errors.Is(err, shamir.ErrChecksum) {
		t.Fatal(err)
	}
	// And on random shares.
	for range 64 {
		shares, err := shamir.Split(secret[:], 2, 3, nil)
		if err != nil {
			t.Fatal(err)
		}
		words := shares[1].Words()
		typo := shareTypo(t, words, 7)
		onlyAt(t, typo, words, 7)
		if _, err := shamir.ShareFromWords(typo); !errors.Is(err, shamir.ErrChecksum) {
			t.Fatal(err)
		}
	}
}
