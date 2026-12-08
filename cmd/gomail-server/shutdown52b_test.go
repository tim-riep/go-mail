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
	"github.com/tim-riep/go-mail/internal/witness"
)

// setServeHook sets serveHook for the test.
func setServeHook(t *testing.T, h func(net.Listener, smtpd.Backend) smtpd.Backend) {
	t.Helper()
	serveHook = h
	t.Cleanup(func() { serveHook = nil })
}

// slowAbortBackend takes every mail and recipient (whatever the free
// space of the host) and opens deliveries that take a second to abort.
// At the end of an Abort, locked receives whether the server lock of st
// is still held (nil: held), then aborted is closed.
type slowAbortBackend struct {
	aborted chan struct{}
	st      *store.Store
	locked  chan error // buffered
}

func (slowAbortBackend) Accepting() error       { return nil }
func (slowAbortBackend) Recipient(string) error { return nil }

func (b slowAbortBackend) Begin(smtpd.Session, string, []string) (smtpd.Delivery, error) {
	return slowAbort{b}, nil
}

type slowAbort struct{ b slowAbortBackend }

func (slowAbort) Write(p []byte) (int, error) { return len(p), nil }
func (slowAbort) Commit() error               { return errors.New("not in this test") }

func (d slowAbort) Abort() {
	time.Sleep(time.Second)
	// The deliveries end before the server lock is released (9.1,
	// task 55, review 52b-1 N1).
	select {
	case d.b.locked <- d.b.st.CheckPeerLock(store.RoleServer):
	default:
	}
	close(d.b.aborted)
}

// startServe runs serve for s until cancel is called and returns the
// addresses of SMTP and the log and the channel of its exit status. At
// the end of the test it cancels and waits for serve.
func startServe(t *testing.T, s *logSetup, serr *lockedBuffer) (smtp, log string, cancel func(), done chan int) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	type addrs struct{ smtp, log string }
	ready := make(chan addrs, 1)
	done, ended := make(chan int, 1), make(chan struct{})
	var sout lockedBuffer
	go func() {
		defer close(ended)
		done <- run(ctx, s.serveArgs(), &sout, serr, func(smtp, log string) { ready <- addrs{smtp, log} })
	}()
	t.Cleanup(func() { cancel(); <-ended })
	select {
	case a := <-ready:
		return a.smtp, a.log, cancel, done
	case code := <-done:
		t.Fatalf("serve ended: %d %s", code, serr.String())
	}
	return "", "", nil, nil
}

// TestServeListenerGone (task 52b, review 52-2 N3): when Serve ends
// because the SMTP listener is gone (closed by someone else), serve
// closes the SMTP server too before it returns: the open session ends
// and the server lock is free.
func TestServeListenerGone(t *testing.T) {
	s := newLogSetup(t)
	lns := make(chan net.Listener, 1)
	setServeHook(t, func(ln net.Listener, b smtpd.Backend) smtpd.Backend { lns <- ln; return b })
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
	(<-lns).Close()
	select {
	case code := <-done:
		if code != 1 {
			t.Fatalf("serve: %d %s", code, serr.String())
		}
	case <-time.After(30 * time.Second):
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

// TestServeLogShutdown (task 52b, review 52-2 N3): when serve stops, a
// request of the log side that is being handled is finished
// (hs.Shutdown), not cut off.
func TestServeLogShutdown(t *testing.T) {
	s := newLogSetup(t)
	var serr lockedBuffer
	_, logAddr, cancel, done := startServe(t, s, &serr)
	c, err := net.Dial("tcp", logAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := bufio.NewReader(c)
	c.SetDeadline(time.Now().Add(10 * time.Second))
	// The handler asks for the body: "100 Continue" shows it runs.
	if _, err := c.Write([]byte("POST " + witness.PathCosign + " HTTP/1.1\r\nHost: log\r\nContent-Type: " + witness.ContentType + "\r\n" +
		"Content-Length: 4\r\nExpect: 100-continue\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	if line, err := r.ReadString('\n'); err != nil || !strings.HasPrefix(line, "HTTP/1.1 100 ") {
		t.Fatalf("expected 100 Continue: %q, %v", line, err)
	}
	if _, err := r.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	cancel()
	// "smtp stopped" is logged just before the log side is stopped.
	deadline := time.Now().Add(30 * time.Second)
	for !strings.Contains(serr.String(), "smtp stopped") {
		if time.Now().After(deadline) {
			t.Fatalf("serve did not stop: %s", serr.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Shutdown waits up to loghttp.SlotWait (5 s) for the handler: the
	// connection stays open meanwhile.
	c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	if b, err := r.ReadByte(); !isTimeout(err) {
		t.Fatalf("the running request was cut off: %q, %v", b, err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("abcd")); err != nil {
		t.Fatal(err)
	}
	if line, err := r.ReadString('\n'); err != nil || !strings.HasPrefix(line, "HTTP/1.1 ") {
		t.Fatalf("no answer to the running request: %q, %v", line, err)
	}
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("serve: %d %s", code, serr.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("serve did not stop")
	}
}
