package main

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/tim-riep/go-mail/internal/smtpd"
	"github.com/tim-riep/go-mail/internal/store"
)

// TestServeStopsSessionsFirst (task 52, F3): when serve stops, it closes
// the SMTP server, which ends the open sessions, before the deferred
// in.Close releases the server lock. By the time serve has returned the
// session is gone and the lock is free.
//
// The session is in DATA, and its delivery takes a second to abort (task
// 52b, review 52-1 R3): serve must have waited for that, not only for
// the connections to be closed. The server lock is still held when the
// abort ends (task 55, review 52b-1 N1).
func TestServeStopsSessionsFirst(t *testing.T) {
	s := newLogSetup(t)
	aborted, locked := make(chan struct{}), make(chan error, 1)
	setServeHook(t, func(net.Listener, smtpd.Backend) smtpd.Backend {
		return slowAbortBackend{aborted: aborted, st: s.st, locked: locked}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addrs := make(chan string, 1)
	done := make(chan int, 1)
	var sout, serr lockedBuffer
	go func() {
		done <- run(ctx, s.serveArgs(), &sout, &serr, func(smtp, _ string) { addrs <- smtp })
	}()
	var addr string
	select {
	case addr = <-addrs:
	case code := <-done:
		t.Fatalf("serve ended: %d %s", code, serr.String())
	}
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
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("serve: %d %s", code, serr.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("serve did not stop")
	}
	// The session ended before serve returned: its delivery is aborted,
	// the connection is closed, with no answer pending (no read timeout).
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
	if logs := serr.String(); !strings.Contains(logs, "smtp stopped") {
		t.Fatalf("log: %s", logs)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
