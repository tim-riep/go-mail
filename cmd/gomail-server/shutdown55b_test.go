package main

import (
	"bufio"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/tim-riep/go-mail/internal/smtpd"
	"github.com/tim-riep/go-mail/internal/store"
)

// TestServeLogListenerGoneSessionsFirst (task 55b, review 55-1 H3): when
// the log side stops serving because its listener is gone, serve closes
// the SMTP server, whose sessions end and abort their deliveries, before
// the deferred in.Close releases the server lock (9.1). The counterpart
// of TestServeStopsSessionsFirst for this way out of serve.
//
// The session is in DATA, and its delivery takes a second to abort; the
// server lock is still held when the abort ends.
func TestServeLogListenerGoneSessionsFirst(t *testing.T) {
	s := newLogSetup(t)
	aborted, locked := make(chan struct{}), make(chan error, 1)
	lns, llns := make(chan net.Listener, 1), make(chan net.Listener, 1)
	setServeHook(t, func(ln net.Listener, _ smtpd.Backend) smtpd.Backend {
		lns <- ln
		return slowAbortBackend{aborted: aborted, st: s.st, locked: locked}
	})
	logListenHook = func(lln net.Listener) { llns <- lln }
	t.Cleanup(func() { logListenHook = nil })
	var serr lockedBuffer
	addr, _, _, done := startServe(t, s, &serr)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := bufio.NewReader(c)
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if line, err := r.ReadString('\n'); err != nil || !strings.HasPrefix(line, "220 ") {
		t.Fatalf("greeting %q, %v", line, err)
	}
	for _, cmd := range []struct{ line, code string }{
		{"HELO client.example", "250 "}, {"MAIL FROM:<a@b.example>", "250 "}, {"RCPT TO:<c@d.example>", "250 "}, {"DATA", "354 "},
	} {
		if _, err := c.Write([]byte(cmd.line + "\r\n")); err != nil {
			t.Fatal(err)
		}
		if line, err := r.ReadString('\n'); err != nil || !strings.HasPrefix(line, cmd.code) {
			t.Fatalf("%s: %q, %v", cmd.line, line, err)
		}
	}
	if err := s.st.CheckPeerLock(store.RoleServer); err != nil {
		t.Fatalf("server lock not held while serving: %v", err)
	}
	logListener(t, llns).Close()
	select {
	case code := <-done:
		if code != 1 {
			t.Fatalf("serve: %d %s", code, serr.String())
		}
	case <-time.After(30 * time.Second):
		// Without srv.Close serve waits for the SMTP server for
		// ever; closing its listener lets the test end.
		(<-lns).Close()
		t.Fatal("serve did not stop")
	}
	select {
	case <-aborted:
	default:
		t.Fatal("serve returned before the session had aborted its delivery")
	}
	if err := <-locked; err != nil {
		t.Fatalf("server lock released while the session was still aborting its delivery: %v", err)
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	if line, err := r.ReadString('\n'); err == nil || isTimeout(err) {
		t.Fatalf("session still open after serve returned: %q, %v", line, err)
	}
	if err := s.st.CheckPeerLock(store.RoleServer); !errors.Is(err, store.ErrPeerLock) {
		t.Fatalf("server lock after serve returned: %v", err)
	}
}
