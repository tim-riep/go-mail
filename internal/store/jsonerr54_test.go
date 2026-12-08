package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

// Tests of task 54: the error of a damaged JSON file names no part of
// its content. Run under go1.26.10 and go1.27.5 (encoding/json on
// JSONv2, whose texts name map keys and quote escapes).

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
	data := []byte(`{"a":`)
	var v map[string]string
	err := json.Unmarshal([]byte(`{"a":1}`), &v)
	for _, tc := range []struct {
		err  error
		want string
	}{
		{&json.SyntaxError{Offset: 3}, "JSON syntax error at byte offset 3"},
		{&json.SyntaxError{Offset: 5}, "JSON ends early"},
		{&json.SyntaxError{Offset: 6}, "JSON ends early"},
		{fmt.Errorf("x: %w", &json.SyntaxError{Offset: 2}), "JSON syntax error at byte offset 2"},
		{err, "JSON value of the wrong type"},
		{&json.UnmarshalTypeError{Value: "secret", Field: "secret"}, "JSON value of the wrong type"},
		// A typed nil (v2_scanner.go transformSyntacticError can return
		// one) is no panic.
		{(*json.SyntaxError)(nil), "JSON not decodable"},
		{errors.New("secret"), "JSON not decodable"},
	} {
		if got := JSONError(data, tc.err); got != tc.want {
			t.Fatalf("%#v: %q, want %q", tc.err, got, tc.want)
		}
	}
}
