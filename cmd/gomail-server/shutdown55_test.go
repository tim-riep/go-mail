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

// TestServeLogListenerGone (task 55, review 52b-2 2b-4): when the log
// side stops serving because its listener is gone (closed by someone
// else), serve closes the SMTP server before it returns: the open
// session ends and the server lock is free.
func TestServeLogListenerGone(t *testing.T) {
	s := newLogSetup(t)
	lns, llns := make(chan net.Listener, 1), make(chan net.Listener, 1)
	setServeHook(t, func(ln net.Listener, b smtpd.Backend) smtpd.Backend { lns <- ln; return b })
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
	c.SetReadDeadline(time.Now().Add(time.Second))
	if line, err := r.ReadString('\n'); err == nil || isTimeout(err) {
		t.Fatalf("session still open after serve returned: %q, %v", line, err)
	}
	if err := s.st.CheckPeerLock(store.RoleServer); !errors.Is(err, store.ErrPeerLock) {
		t.Fatalf("server lock after serve returned: %v", err)
	}
}

// logListener returns the log listener that logListenHook sent on llns.
// The hook runs before serve reports its addresses, the wait is only a
// bound (task 55b, review 55-1 H2): without the hook the test fails
// here instead of at the timeout of the package.
func logListener(t *testing.T, llns chan net.Listener) net.Listener {
	t.Helper()
	select {
	case lln := <-llns:
		return lln
	case <-time.After(30 * time.Second):
		t.Fatal("logListenHook not called")
	}
	return nil
}
