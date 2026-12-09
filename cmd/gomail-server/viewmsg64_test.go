package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tim-riep/go-mail/internal/ceremony"
	"github.com/tim-riep/go-mail/internal/translog"
)

// TestAddressAddLogInconsistent (task 64, decision 3): an error of the
// log that says nothing about admin-<gen>.cert, here ErrConsistency of a
// rolled-back tree.rec (an entry beyond the next index), is reported by
// "address add" as it is, not under adminCertInvalid; the exit status
// stays 1 and nothing is logged or assigned. A certificate the log does
// not hold with these bytes stays adminCertInvalid
// (TestAddressAddForgedCert).
func TestAddressAddLogInconsistent(t *testing.T) {
	s := newLogSetup(t)
	size := s.treeSize(t)
	data, err := os.ReadFile(filepath.Join(s.data, filepath.FromSlash(translog.EntryPath(size-1))))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.data, filepath.FromSlash(translog.EntryPath(size+1))), data, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	args := []string{"address", "add", "info@example.org", "--mailbox", s.mbx.String(), "--data", s.data,
		"--admin-key", filepath.Join(s.keys, ceremony.AdminKeyFile), "--pin", s.pin}
	code := run(context.Background(), args, &out, &errb, nil)
	msg := errb.String()
	want := "gomail-server: translog: log is inconsistent: an entry beyond the committed size exists (tree.rec rolled back?)\n"
	if code != 1 || strings.Contains(msg, adminCertInvalid) || !strings.HasSuffix(msg, want) {
		t.Fatalf("exit status %d: %q, want the end %q", code, msg, want)
	}
	if n := s.treeSize(t); n != size {
		t.Fatalf("logged: %d entries, before %d", n, size)
	}
	if a, err := s.st.LoadAddresses(); err != nil || len(a) != 0 {
		t.Fatalf("addresses.json: %v %v", a, err)
	}
}
