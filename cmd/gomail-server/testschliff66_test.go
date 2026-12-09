package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tim-riep/go-mail/internal/ceremony"
	"github.com/tim-riep/go-mail/internal/keys"
	"github.com/tim-riep/go-mail/internal/store"
	"github.com/tim-riep/go-mail/internal/translog"
)

// Tests of task 66 (test polish after task 64; identityKey as decision 3
// of task 64).

// TestAddressAddCertNotInLog (Rev-64-2 N1): admin-2.cert, validly signed
// by identity generation 1 of the pin and certifying the admin key, but
// never logged: the log's CheckPlatform says ErrNotInLog, and "address
// add" refuses with adminCertInvalid and exit status 1 before anything
// is logged or addresses.json changes. Counter-proof: without
// ErrNotInLog among the errors of notValidEntry the cause would be
// reported bare, without adminCertInvalid.
func TestAddressAddCertNotInLog(t *testing.T) {
	s := newLogSetup(t)
	size := s.treeSize(t)
	now := time.Now().UnixMilli()
	adminPub, adminPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := keys.NewPlatformCert(s.identityPriv(t), 1, keys.RoleAdmin, 2, adminPub, now-60_000)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.Verify(s.p.Pub); err != nil {
		t.Fatalf("admin-2.cert not signed by identity 1 of the pin: %v", err)
	}
	enc, err := cert.Encode()
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		store.PlatformFileName("admin", 2, "cert"): enc,
		store.PlatformFileName("admin", 2, "pub"):  adminPub,
	} {
		if err := store.WriteFileAtomic(s.st.Path("platform", name), data); err != nil {
			t.Fatal(err)
		}
	}
	setAddressClock(t, now)
	args := []string{"address", "add", "notlogged@example.org", "--mailbox", s.mbx.String(), "--data", s.data,
		"--admin-key", writeAdminKey(t, s, 2, adminPriv), "--pin", s.pin}
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb, nil)
	msg := errb.String()
	if code != 1 || !strings.Contains(msg, "gomail-server: "+adminCertInvalid+": "+translog.ErrNotInLog.Error()) {
		t.Fatalf("exit status %d: %q", code, msg)
	}
	if n := s.treeSize(t); n != size {
		t.Fatalf("logged: %d entries, before %d", n, size)
	}
	if a, err := s.st.LoadAddresses(); err != nil || len(a) != 0 {
		t.Fatalf("addresses.json: %v %v", a, err)
	}
}

// TestAddressAddSuccessionLogError (task 66, point 4): admin-1.cert names
// identity_gen 2 above the pin's identity list, so identityKey looks up
// identity-2.succ in the log. Without it the finding is adminCertInvalid
// (succession not in the log). With tree.rec rolled back (an entry
// beyond the next index) the Lookup fails with ErrConsistency, which
// says nothing about the succession: "address add" reports it as it is,
// not under adminCertInvalid, with exit status 1, and nothing is logged.
// The certificate is signed with a fresh key standing for identity 2,
// not with identity 1: an identityKey that swallowed the log error
// (and fell back to the key of identity 1) then makes it
// adminCertInvalid before CheckPlatform could report the same
// ErrConsistency (Rev-66-1 N1, mutant R2).
func TestAddressAddSuccessionLogError(t *testing.T) {
	s := newLogSetup(t)
	size := s.treeSize(t)
	orig, err := s.st.ReadPlatformCert(keys.RoleAdmin, 1)
	if err != nil {
		t.Fatal(err)
	}
	_, id2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := keys.NewPlatformCert(id2, 2, keys.RoleAdmin, 1, orig.Pub, orig.ValidFrom)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := cert.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WriteFileAtomic(s.st.Path("platform", store.PlatformFileName("admin", 1, "cert")), enc); err != nil {
		t.Fatal(err)
	}
	add := func() (int, string) {
		t.Helper()
		var out, errb bytes.Buffer
		args := []string{"address", "add", "info@example.org", "--mailbox", s.mbx.String(), "--data", s.data,
			"--admin-key", filepath.Join(s.keys, ceremony.AdminKeyFile), "--pin", s.pin}
		return run(context.Background(), args, &out, &errb, nil), errb.String()
	}

	code, msg := add()
	if code != 1 || !strings.Contains(msg, "gomail-server: "+adminCertInvalid+": succession to identity generation 2 not in the log") {
		t.Fatalf("no identity-2.succ: exit status %d: %q", code, msg)
	}

	data, err := os.ReadFile(filepath.Join(s.data, filepath.FromSlash(translog.EntryPath(size-1))))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.data, filepath.FromSlash(translog.EntryPath(size+1))), data, 0o600); err != nil {
		t.Fatal(err)
	}
	code, msg = add()
	want := "gomail-server: translog: log is inconsistent: an entry beyond the committed size exists (tree.rec rolled back?)\n"
	if code != 1 || strings.Contains(msg, adminCertInvalid) || !strings.HasSuffix(msg, want) {
		t.Fatalf("rolled-back tree.rec: exit status %d: %q, want the end %q", code, msg, want)
	}
	if n := s.treeSize(t); n != size {
		t.Fatalf("logged: %d entries, before %d", n, size)
	}
	if a, err := s.st.LoadAddresses(); err != nil || len(a) != 0 {
		t.Fatalf("addresses.json: %v %v", a, err)
	}
}

// errLookupLog is a translog.Log whose Lookup fails with err.
type errLookupLog struct {
	translog.Log
	err error
}

func (l errLookupLog) Lookup(translog.Kind, []byte) ([]translog.Entry, error) {
	return nil, l.err
}

// TestIdentityKeyLookupError (task 66, point 4): an error of the Lookup
// of identity-<g>.succ that says the succession is missing or invalid
// (ErrNotInLog, also ErrPending, ErrMismatch, ErrEntry) is returned as it
// is and stays adminCertInvalid in "address add"; any other error of the
// log (ErrConsistency, ErrIO, an error of no translog kind) is returned
// as a logError with that error, which "address add" reports bare
// (TestAddressAddSuccessionLogError).
func TestIdentityKeyLookupError(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ids := []translog.Identity{{Gen: 1, Pub: pub}}
	for _, tc := range []struct {
		err    error
		target error // the error value identityKey must carry
		log    bool  // a logError
	}{
		{fmt.Errorf("%w: identity-2.succ", translog.ErrNotInLog), translog.ErrNotInLog, false},
		{translog.ErrPending, translog.ErrNotInLog, false},
		{fmt.Errorf("%w: identity-2.succ", translog.ErrMismatch), translog.ErrMismatch, false},
		{fmt.Errorf("%w: identity-2.succ", translog.ErrEntry), translog.ErrEntry, false},
		{fmt.Errorf("%w: an entry beyond", translog.ErrConsistency), translog.ErrConsistency, true},
		{translog.ErrRevokedHead, translog.ErrConsistency, true},
		{fmt.Errorf("%w: read", translog.ErrIO), translog.ErrIO, true},
		{os.ErrPermission, os.ErrPermission, true},
	} {
		k, err := identityKey(errLookupLog{err: tc.err}, ids, 2)
		var le logError
		isLog := errors.As(err, &le)
		if k != nil || !errors.Is(err, tc.target) || isLog != tc.log || (isLog && le.err != tc.err) {
			t.Errorf("%v: key %x, %v (logError %v), want %v, logError %v", tc.err, []byte(k), err, isLog, tc.target, tc.log)
		}
		if notValidEntry(tc.err) == tc.log {
			t.Errorf("%v: notValidEntry %v", tc.err, !tc.log)
		}
	}
}
