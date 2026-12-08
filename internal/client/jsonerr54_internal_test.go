package client

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestLoadStateErrorNoContent (task 54): a damaged state file whose map
// keys or values are an address is errDamagedState, the message names
// no part of it and the error of encoding/json is not wrapped, under
// go1.26.10 and go1.27.5 (JSONv2 names map keys and quotes escapes).
func TestLoadStateErrorNoContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	for _, tc := range []struct {
		name, data, want string
	}{
		{"mailboxes key", `{"mailboxes":{"secret.person@example.net":1}}`, "^JSON value of the wrong type$"},
		{"versions key", `{"mailboxes":{"m":{"versions":{"secret.person@example.net":"x"}}}}`, "^JSON value of the wrong type$"},
		{"user id value", `{"user_id":["secret.person@example.net"]}`, "^JSON value of the wrong type$"},
		{"escape in key", `{"checkpointed":{"secret.person@example.net\uZZZZ":"x"}}`, `^JSON syntax error at byte offset \d+$`},
		{"escape in value", `{"user_id":"\uperson@example.net"}`, `^JSON syntax error at byte offset \d+$`},
		{"end", `{"mailboxes":{"secret.person@example.net"`, "^JSON ends early$"},
	} {
		if err := os.WriteFile(path, []byte(tc.data), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := loadState(path)
		if !errors.Is(err, errDamagedState) {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if errors.As(err, new(*json.SyntaxError)) || errors.As(err, new(*json.UnmarshalTypeError)) {
			t.Fatalf("%s: the error of encoding/json is wrapped: %v", tc.name, err)
		}
		desc, ok := strings.CutPrefix(err.Error(), "client: damaged state file: ")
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
