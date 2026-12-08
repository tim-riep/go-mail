package main

import (
	"bytes"
	"context"
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestAddressAddDamagedAddressesNoAddress (task 54): "address add" with
// a damaged addresses.json whose map key or value is another address
// fails (exit status 1, nothing logged, the file unchanged) and stderr
// names neither that address nor the one given, under go1.26.10 and
// go1.27.5 (encoding/json on JSONv2 names map keys and quotes escapes).
func TestAddressAddDamagedAddressesNoAddress(t *testing.T) {
	s := newLogSetup(t)
	for _, tc := range []struct {
		name, data, want string
	}{
		{"key", `{"addresses":{"secret.person@example.net":1}}`, "JSON value of the wrong type"},
		{"value", `{"addresses":["secret.person@example.net"]}`, "JSON value of the wrong type"},
		{"escape", `{"addresses":{"secret.person@example.net\uZZZZ":"x"}}`, `JSON syntax error at byte offset \d+`},
		{"end", `{"addresses":{"secret.person@example.net"`, "JSON ends early"},
	} {
		if err := os.WriteFile(s.st.AddressesFile(), []byte(tc.data), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errb bytes.Buffer
		code := run(context.Background(), s.addArgs("info@example.org", s.mbx), &out, &errb, nil)
		if code != 1 {
			t.Fatalf("%s: exit %d %s", tc.name, code, errb.String())
		}
		if !regexp.MustCompile(`(^|\n)gomail-server: store: invalid record: addresses\.json: ` + tc.want + "\n$").MatchString(errb.String()) {
			t.Fatalf("%s: stderr %q", tc.name, errb.String())
		}
		msg := strings.ToLower(errb.String() + out.String())
		for _, a := range []string{"secret", "person", "example", "info", "@", `\u`} {
			if strings.Contains(msg, a) {
				t.Fatalf("%s: %q in the output %q", tc.name, a, msg)
			}
		}
		if n := s.logged(t, "info@example.org"); n != 0 {
			t.Fatalf("%s: %d log entries", tc.name, n)
		}
		if after, _ := os.ReadFile(s.st.AddressesFile()); string(after) != tc.data {
			t.Fatalf("%s: addresses.json changed", tc.name)
		}
	}
}
