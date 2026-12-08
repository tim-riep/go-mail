package translog

import (
	"errors"
	"regexp"
	"strings"
	"testing"
)

// TestUnmarshalStateErrorNoContent (task 54): a damaged audit index
// whose map keys or values are an address is ErrConsistency, and the
// message names no part of it, under go1.26.10 and go1.27.5 (JSONv2
// names map keys and quotes escapes).
func TestUnmarshalStateErrorNoContent(t *testing.T) {
	for _, tc := range []struct {
		name, data, want string
	}{
		{"addresses key", `{"addresses":{"secret.person@example.net":1}}`, "^JSON value of the wrong type$"},
		{"valid key", `{"valid":{"secret.person@example.net":{"i":"x"}}}`, "^JSON value of the wrong type$"},
		{"epochs value", `{"epochs":{"x":"secret.person@example.net"}}`, "^JSON value of the wrong type$"},
		{"escape in key", `{"users":{"secret.person@example.net\uZZZZ":{}}}`, `^JSON syntax error at byte offset \d+$`},
		{"escape in value", `{"invalid":[{"i":1,"err":"\uperson@example.net"}]}`, `^JSON syntax error at byte offset \d+$`},
		{"end", `{"certs":{"secret.person@example.net"`, "^JSON ends early$"},
	} {
		_, err := unmarshalState([]byte(tc.data), nil, nil, nil)
		if !errors.Is(err, ErrConsistency) {
			t.Fatalf("%s: %v", tc.name, err)
		}
		desc, ok := strings.CutPrefix(err.Error(), ErrConsistency.Error()+": audit index: ")
		if !ok || !regexp.MustCompile(tc.want).MatchString(desc) {
			t.Fatalf("%s: message %q", tc.name, err)
		}
		for _, s := range []string{"secret", "person", "example", "@", `\u`, "unmarshal", "character", "escape", "struct", "field"} {
			if strings.Contains(err.Error(), s) {
				t.Fatalf("%s: %q in the message %q", tc.name, s, err)
			}
		}
	}
}
