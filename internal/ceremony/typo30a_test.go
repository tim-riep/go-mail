package ceremony

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/shamir"
)

// swapWords returns a copy of the words of a share with word i swapped
// with the first later word for which shamir.ShareFromWords reports
// shamir.ErrChecksum. Two equal words, swapped, give the same share
// (task 30A).
func swapWords(t testing.TB, words []string, i int) []string {
	t.Helper()
	for j := i + 1; j < len(words); j++ {
		ws := append([]string(nil), words...)
		ws[i], ws[j] = ws[j], ws[i]
		if _, err := shamir.ShareFromWords(ws); errors.Is(err, shamir.ErrChecksum) {
			return ws
		}
	}
	t.Fatalf("no swap with word %d breaks the checksum", i+1)
	return nil
}

// TestSwapWords: swapWords breaks the checksum of shares whose word i+1
// equals a later word j+1, where swapping the two changes nothing, for
// i = 0 (TestInitProbeFails, cmd/gomail-ceremony) and i = 3
// (cmd/gomailctl) and, without the race detector, every other i up to
// word 28, and every later j up to the last word, so that a helper
// swapping with any fixed later word unchecked fails here (task 33C for
// i = 0 and 3, task 42A for the other words; before task 33C, only words
// 1 and 2). Every word but the last, word 29 too (equal to word 30, it
// leaves swapWords no word to swap with), is checked on the shares of a
// fixed split (fixedShares); words 1 and 4 on random shares as well.
//
// Each check decodes a share with ShareFromWords, which compares each
// word with the whole list (keys.LookupWord, constant time); under the
// race detector, every word took 21 s instead of 3 s for words 1 and 4
// (on a busy machine). The race detector finds nothing here (one
// goroutine, no shared state); each run without it checks every word
// (task 42A): go test without -race, and GOARCH=386, where -race is not
// available. Of the steps of the full run (race and race with tags,
// GOARCH=386 with tags), only GOARCH=386 does (review of task 42 A, L1
// of the first reviewer). TestRaceEnabled checks raceEnabled.
func TestSwapWords(t *testing.T) {
	for i := 0; i < shamir.ShareWords-2; i++ {
		if raceEnabled && i != 0 && i != 3 {
			continue
		}
		for j := i + 1; j < shamir.ShareWords; j++ {
			checkSwap(t, fmt.Sprintf("words %d and %d equal", i+1, j+1), equalWordsShare(t, i, j), i)
		}
	}
	for n, ws := range fixedShares(t) {
		for i := 0; i < shamir.ShareWords-1; i++ {
			checkSwap(t, fmt.Sprintf("fixed share %d", n+1), ws, i)
		}
	}
	secret := sha256.Sum256([]byte("task 30A share"))
	shares, err := shamir.Split(secret[:], 2, 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	for n, s := range shares {
		for _, i := range []int{0, 3} {
			checkSwap(t, fmt.Sprintf("random share %d", n+1), s.Words(), i)
		}
	}
}

// checkSwap fails unless swapWords(t, words, i) swaps word i+1 with one
// later word and shamir.ShareFromWords reports shamir.ErrChecksum for the
// result; what names the share.
func checkSwap(t *testing.T, what string, words []string, i int) {
	t.Helper()
	got := swapWords(t, words, i)
	if _, err := shamir.ShareFromWords(got); !errors.Is(err, shamir.ErrChecksum) {
		t.Fatalf("%s, swap with word %d: %v", what, i+1, err)
	}
	if len(got) != len(words) {
		t.Fatalf("%s: %d words, want %d", what, len(got), len(words))
	}
	var changed []int
	for j := range words {
		if got[j] != words[j] {
			changed = append(changed, j)
		}
	}
	if len(changed) != 2 || changed[0] != i || got[i] != words[changed[1]] || got[changed[1]] != words[i] {
		t.Fatalf("%s, swap with word %d: words %v (from 0) changed", what, i+1, changed)
	}
}

// equalWordsShare returns the words of a share whose words i+1 and j+1
// are equal (i < j). The binary form of a share (version 1, identifier,
// threshold, index, y) has 296 bits; the checksum, the first 4 bytes of
// SHA-256("gomail/v1/share" || 0x00 || binary form), and two zero bits
// follow. The bits of word i+1 in the binary form are copied to those of
// word j+1 there, and those facing the two zero bits are cleared; where
// word j+1 reaches into the checksum (from word 27 on), four bytes in y
// apart from both words count up until the two match: bytes 20 to 23
// (bits 160 to 191) if word i+1 ends before them, else bytes 5 to 8 (bits
// 40 to 71, before word 15). The words are those of Share.Words.
func equalWordsShare(t *testing.T, i, j int) []string {
	t.Helper()
	const payload = shamir.ShareSize * 8
	if i < 0 || i >= j || j >= shamir.ShareWords {
		t.Fatalf("words %d and %d", i+1, j+1)
	}
	count := 20
	if i*11+11 > count*8 {
		count = 5
	}
	bit := func(b []byte, n int) byte {
		if n/8 >= len(b) {
			return 0
		}
		return b[n/8] >> (7 - n%8) & 1
	}
	set := func(b []byte, n int, x byte) {
		b[n/8] = b[n/8]&^(1<<(7-n%8)) | x<<(7-n%8)
	}
	word := func(b []byte, k int) int {
		v := 0
		for n := k * 11; n < k*11+11; n++ {
			v = v<<1 | int(bit(b, n))
		}
		return v
	}
	// Threshold 2 and index 0x81: word 1 copied to word 3 makes the
	// threshold at least 4, to word 4 clears all bits of the index but
	// the first; word 2 copied to word 3 makes it 0x47, to word 4 the
	// index 0xe8, word 3 to word 4 the index 0x80. Copied to word 30,
	// word 3 loses its last two bits, which face the two zero bits there:
	// the last of the threshold (0 already) and the first of the index,
	// which leaves the index 0x01. ShareFromWords below checks.
	p := make([]byte, shamir.ShareSize)
	p[0], p[1], p[2], p[3], p[4] = 1, 0x5a, 0x3c, 2, 0x81
	y := sha256.Sum256([]byte("task 33C share"))
	copy(p[5:], y[:])
	for k := 0; k < 11; k++ {
		from, to := i*11+k, j*11+k
		switch {
		case to < payload:
			set(p, to, bit(p, from))
		case to >= payload+32 && from < payload:
			set(p, from, 0)
		}
	}
	var b []byte
	for n := uint32(1); ; n++ {
		h := sha256.New()
		h.Write([]byte("gomail/v1/share\x00"))
		h.Write(p)
		b = h.Sum(append([]byte(nil), p...))[:shamir.ShareSize+4]
		if word(b, i) == word(b, j) {
			break
		}
		if j*11+11 <= payload || n == 1<<20 {
			t.Fatalf("words %d and %d: no match", i+1, j+1)
		}
		binary.BigEndian.PutUint32(p[count:count+4], n)
	}
	// The words of payload and checksum, without the lookup in constant
	// time of Share.Words; ShareFromWords shows they are the words of p.
	list := keys.Wordlist()
	words := make([]string, shamir.ShareWords)
	for k := range words {
		words[k] = list[word(b, k)]
	}
	if words[i] != words[j] {
		t.Fatalf("words %d and %d differ: %q %q", i+1, j+1, words[i], words[j])
	}
	s, err := shamir.ShareFromWords(words)
	if err != nil || !bytes.Equal(s.Bytes(), p) {
		t.Fatalf("words %d and %d: %v", i+1, j+1, err)
	}
	return words
}

// TestSwapWordsCopies: the copies of swapWords in cmd/gomail-ceremony and
// cmd/gomailctl (the test packages share no helper) are, comments aside,
// the function above that TestSwapWords tests, with the same imports for
// errors and shamir (task 33C).
func TestSwapWordsCopies(t *testing.T) {
	imports := map[string]string{
		"errors": "errors",
		"shamir": "github.com/tim-riep/go-mail/internal/shamir",
	}
	var want string
	for _, name := range []string{
		"typo30a_test.go",
		"../../cmd/gomail-ceremony/typo30a_test.go",
		"../../cmd/gomailctl/typo30a_test.go",
	} {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, filepath.FromSlash(name), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			as := path[strings.LastIndex(path, "/")+1:]
			if imp.Name != nil {
				as = imp.Name.Name
			}
			if w, ok := imports[as]; ok && w != path {
				t.Errorf("%s: %s is %q, want %q", name, as, path, w)
			}
		}
		var got []string
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Name.Name == "swapWords" {
				var b bytes.Buffer
				if err := format.Node(&b, fset, fd); err != nil {
					t.Fatal(err)
				}
				got = append(got, b.String())
			}
		}
		switch {
		case len(got) != 1:
			t.Errorf("%s: %d functions swapWords, want 1", name, len(got))
		case want == "":
			want = got[0]
		case got[0] != want:
			t.Errorf("%s: swapWords\n%s\nwant (internal/ceremony)\n%s", name, got[0], want)
		}
	}
	if want == "" {
		t.Fatal("no swapWords in internal/ceremony")
	}
}
