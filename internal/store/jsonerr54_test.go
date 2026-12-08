package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"
)

// Tests of task 54: the error of a damaged JSON file names no part of
// its content. Run under go1.26.10 and go1.27.5 (encoding/json on
// JSONv2, whose texts name map keys and quote escapes); they build and
// pass with either encoding/json, also with GOEXPERIMENT=nojsonv2 (task
// 55b, review 55-1 N1). Cases that need JSONv2 are in
// jsonerr55b_jsonv2_test.go.

// jsonErrCases are damaged files whose map keys or values are an
// address, with the description JSONError gives (a pattern where the
// offset differs between the toolchains).
var jsonErrCases = []struct {
	name, data, want string
}{
	{"key, wrong type", `{"addresses":{"secret.person@example.net":1}}`, "^JSON value of the wrong type$"},
	{"key, array", `{"addresses":{"secret.person@example.net":["x"]}}`, "^JSON value of the wrong type$"},
	{"value, wrong type", `{"addresses":["secret.person@example.net"]}`, "^JSON value of the wrong type$"},
	{"escape in key", `{"addresses":{"secret.person@example.net\uZZZZ":"x"}}`, `^JSON syntax error at byte offset \d+$`},
	{"escape in value", `{"addresses":{"a@b.example":"\uperson@example.net"}}`, `^JSON syntax error at byte offset \d+$`},
	{"control byte", "{\"addresses\":{\"secret.person@example.net\x01\":\"x\"}}", `^JSON syntax error at byte offset \d+$`},
	{"trailing", `{"addresses":{"a@b.example":"x"}} secret.person@example.net`, "^JSON syntax error at byte offset 35$"},
	{"end in key", `{"addresses":{"secret.person@example.net"`, "^JSON ends early$"},
	{"end after value", `{"addresses":{"secret.person@example.net":"x"}`, "^JSON ends early$"},
	// The last octet is wrong, the input does not end early (task 55,
	// review 54-1 N2).
	{"brace too many", `{"addresses":{"secret.person@example.net":"x"}}}`, "^JSON syntax error at byte offset 48$"},
}

// noContent fails unless msg holds no part of the damaged files.
func noContent(t *testing.T, name, msg string) {
	t.Helper()
	for _, s := range []string{"secret", "person", "example", "@", `\u`, "unmarshal", "character", "escape", "struct", "addressesJSON", "field"} {
		if strings.Contains(msg, s) {
			t.Fatalf("%s: %q in the message %q", name, s, msg)
		}
	}
}

func TestLoadAddressesErrorNoContent(t *testing.T) {
	s, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range jsonErrCases {
		if err := os.WriteFile(s.AddressesFile(), []byte(tc.data), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := s.LoadAddresses()
		if !errors.Is(err, ErrRecord) {
			t.Fatalf("%s: %v", tc.name, err)
		}
		desc, ok := strings.CutPrefix(err.Error(), ErrRecord.Error()+": addresses.json: ")
		if !ok || !regexp.MustCompile(tc.want).MatchString(desc) {
			t.Fatalf("%s: message %q", tc.name, err)
		}
		noContent(t, tc.name, err.Error())
		// AddAddress reads the same file under the lock.
		if _, err := s.AddAddress("info@example.org", ID{4}); !errors.Is(err, ErrRecord) || strings.Contains(err.Error(), "secret") {
			t.Fatalf("%s: AddAddress: %v", tc.name, err)
		}
	}
}

func TestJSONError(t *testing.T) {
	unmarshal := func(data string) error {
		var v map[string]string
		return json.Unmarshal([]byte(data), &v)
	}
	syntax, end, extra, wrongType := unmarshal(`{"a":x}`), unmarshal(`{"a":`), unmarshal(`{"a":"x"}}`), unmarshal(`{"a":1}`)
	for _, tc := range []struct {
		data string
		err  error
		want string
	}{
		{`{"a":x}`, syntax, "JSON syntax error at byte offset 6"},
		{`{"a":`, end, "JSON ends early"},
		// The wrong octet is the last one (task 55, review 54-1 N2).
		{`{"a":"x"}}`, extra, "JSON syntax error at byte offset 10"},
		{`{"a":`, &json.SyntaxError{Offset: 3}, "JSON syntax error at byte offset 3"},
		{`{"a":`, &json.SyntaxError{Offset: 5}, "JSON syntax error at byte offset 5"},
		{`{"a":1}`, wrongType, "JSON value of the wrong type"},
		{`{"a":1}`, &json.UnmarshalTypeError{Value: "secret", Field: "secret"}, "JSON value of the wrong type"},
		// json.Unmarshal does not wrap its errors: a wrapped one is
		// not looked into.
		{`{"a":x}`, fmt.Errorf("x: %w", syntax), "JSON not decodable"},
		{`{"a":1}`, fmt.Errorf("x: %w", wrongType), "JSON not decodable"},
		// A typed nil is no panic, wrapped or not (task 55, review
		// 54-1 N1: since Go 1.27 errors.As calls the Unwrap of
		// *json.UnmarshalTypeError, which reads its receiver).
		{`{"a":`, (*json.SyntaxError)(nil), "JSON not decodable"},
		{`{"a":`, (*json.UnmarshalTypeError)(nil), "JSON not decodable"},
		{`{"a":`, fmt.Errorf("w: %w", (*json.SyntaxError)(nil)), "JSON not decodable"},
		{`{"a":`, fmt.Errorf("w: %w", (*json.UnmarshalTypeError)(nil)), "JSON not decodable"},
		{`{"a":`, errors.Join((*json.UnmarshalTypeError)(nil), (*json.SyntaxError)(nil)), "JSON not decodable"},
		{`{"a":`, fmt.Errorf("w: %w", (*fs.PathError)(nil)), "JSON not decodable"},
		{`{"a":`, nil, "JSON not decodable"},
		{`{"a":`, errors.New("secret"), "JSON not decodable"},
	} {
		if got := JSONError([]byte(tc.data), tc.err); got != tc.want {
			t.Fatalf("%q, %T: %q, want %q", tc.data, tc.err, got, tc.want)
		}
	}
	// The end in an escape is a syntax error, not an early end: JSONv2
	// reports the offset of the string (6), encoding/json without JSONv2
	// the end of the input (10) with another text. The offset is not
	// fixed here (task 55b, review 55-1 N1).
	data := `{"a":"\u12`
	got := JSONError([]byte(data), unmarshal(data))
	if !regexp.MustCompile(`^JSON syntax error at byte offset \d+$`).MatchString(got) {
		t.Fatalf("%q: %q", data, got)
	}
	noContent(t, data, got)
}
