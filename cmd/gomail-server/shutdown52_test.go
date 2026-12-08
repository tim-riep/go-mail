package main

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/tim-riep/go-mail/internal/store"
)

// TestServeStopsSessionsFirst (task 52, F3): when serve stops, it closes
// the SMTP server, which ends the open sessions, before the deferred
// in.Close releases the server lock. By the time serve has returned the
// session is gone and the lock is free.
func TestServeStopsSessionsFirst(t *testing.T) {
	s := newLogSetup(t)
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
	if _, err := c.Write([]byte("HELO client.example\r\n")); err != nil {
		t.Fatal(err)
	}
	if line, err := r.ReadString('\n'); err != nil || !strings.HasPrefix(line, "250 ") {
		t.Fatalf("HELO %q, %v", line, err)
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
	// The session ended before serve returned: the connection is closed,
	// with no answer pending (no read timeout).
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
