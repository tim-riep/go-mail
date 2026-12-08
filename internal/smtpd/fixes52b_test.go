package smtpd

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// TestAbortOnceFailThenTooSlow (task 52b, review 52-1 R2): a message
// rejected in DATA (554, which aborts the delivery) whose session then
// ends on a too low rate (the abort path of the timeout) is aborted
// exactly once.
func TestAbortOnceFailThenTooSlow(t *testing.T) {
	b := newFake("info@x.example")
	// 1200 octets: too long, fail aborts. The next window has 1 octet:
	// too slow.
	c := runScript(t, b, dataPrefix+strings.Repeat("x", 1200)+"\r\n", "y", "")
	if got := strings.Join(c.codes(), " "); got != "220 250 250 250 354 421" {
		t.Fatalf("replies %s: %q", got, c.out.String())
	}
	if b.aborted != 1 {
		t.Fatalf("aborted %d times, want 1", b.aborted)
	}
}

// panicOnHandler is a slog handler that panics at the record with
// message msg.
type panicOnHandler struct {
	slog.Handler
	msg string
}

func (h panicOnHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == h.msg {
		panic("bug at " + h.msg)
	}
	return h.Handler.Handle(ctx, r)
}

// TestCommitPanicLogged (task 52b, review 52-1 R1): a panic inside Commit
// leaves the delivery in an unknown state until a restart; that gets a
// line of its own, without addresses or content. A panic before Commit
// (the delivery is aborted) or after it returned (the delivery is done)
// does not.
func TestCommitPanicLogged(t *testing.T) {
	const line = "smtp delivery in unknown state, a restart runs its recovery"
	for _, tc := range []struct {
		name    string
		b       Backend
		panicOn string // a log message that panics
		logged  bool
	}{
		{"in Commit", panicCommitBackend{newFake("info@x.example")}, "", true},
		{"in Write", panicBackend{newFake("info@x.example")}, "", false},
		{"after Commit", newFake("info@x.example"), "smtp message accepted", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs syncBuffer
			c := &scriptConn{in: []byte(dataPrefix + "Subject: secret\r\n\r\nbody\r\n.\r\nQUIT\r\n"), now: time.Unix(1_800_000_000, 0)}
			cfg := Config{Hostname: "script", Now: c.Now,
				Logger: slog.New(panicOnHandler{slog.NewTextHandler(&logs, nil), tc.panicOn})}.withDefaults()
			s := newSession(cfg, tc.b, nil, c, "192.0.2.1")
			s.run()
			out := logs.String()
			want := 0
			if tc.logged {
				want = 1
			}
			if got := strings.Count(out, line); got != want {
				t.Fatalf("%d lines %q, log:\n%s", got, line, out)
			}
			if !strings.Contains(out, `reason="internal error"`) {
				t.Fatalf("session end not logged:\n%s", out)
			}
			if tc.logged && !regexp.MustCompile(`level=ERROR msg="`+line+`" session=`+s.info.ID+` reason="internal error in commit"\n`).MatchString(out) {
				t.Fatalf("log:\n%s", out)
			}
			for _, p := range []string{"a@b", "info@x.example", "secret", "body", "192.0.2.1"} {
				if strings.Contains(out, p) {
					t.Fatalf("log names %q:\n%s", p, out)
				}
			}
		})
	}
}

// seqListener answers the accepts with errs in order, a nil entry with a
// connection whose client is already gone; once errs is used up, Accept
// waits for Close.
type seqListener struct {
	mu     sync.Mutex
	errs   []error
	closed chan struct{}
	once   sync.Once
}

func (l *seqListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if len(l.errs) == 0 {
		l.mu.Unlock()
		<-l.closed
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: net.ErrClosed}
	}
	err := l.errs[0]
	l.errs = l.errs[1:]
	l.mu.Unlock()
	if err != nil {
		return nil, err
	}
	client, server := net.Pipe()
	client.Close()
	return server, nil
}

func (l *seqListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *seqListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2525} }

// TestAcceptBackoffReset (task 52b, review 52-1 R3 B): a successful accept
// resets the wait; the next error waits minAcceptDelay again.
func TestAcceptBackoffReset(t *testing.T) {
	emfile := &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept4", syscall.EMFILE)}
	l := &seqListener{errs: []error{emfile, emfile, nil, emfile}, closed: make(chan struct{})}
	var logs syncBuffer
	s := NewServer(Config{Logger: slog.New(slog.NewTextHandler(&logs, nil))}, newFake("info@x.example"))
	done := make(chan error, 1)
	go func() { done <- s.Serve(l) }()
	deadline := time.Now().Add(10 * time.Second)
	for strings.Count(logs.String(), "smtp accept failed") < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("log: %s", logs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	s.Close()
	if err := <-done; !errors.Is(err, ErrClosed) {
		t.Fatalf("Serve after Close: %v", err)
	}
	var retries []string
	for _, m := range regexp.MustCompile(`retry=(\S+)`).FindAllStringSubmatch(logs.String(), -1) {
		retries = append(retries, m[1])
	}
	if got := strings.Join(retries, " "); got != "5ms 10ms 5ms" {
		t.Fatalf("waits %s, want 5ms 10ms 5ms", got)
	}
}

// TestPartLenCapped (task 52b, review 52-1 R3 F): the length of a partial
// line kept across read errors stays at MaxLineLen+1 however long the
// line gets, so that it cannot wrap (int is 32 bits on 386) and let the
// line grow again; the octets are not kept.
//
// The second script keeps 500 octets of the line first: when the line
// becomes too long they are dropped as well (task 55, review 52b-2 2b-2).
func TestPartLenCapped(t *testing.T) {
	type step struct{ n, partLen, kept int }
	for _, tc := range []struct {
		splits []int
		steps  []step
	}{
		{[]int{2 * MaxLineLen, 5 * MaxLineLen}, []step{{2 * MaxLineLen, MaxLineLen + 1, 0}, {3 * MaxLineLen, MaxLineLen + 1, 0}}},
		{[]int{500, 1100, 5 * MaxLineLen}, []step{{500, 500, 500}, {600, MaxLineLen + 1, 0}, {5*MaxLineLen - 1100, MaxLineLen + 1, 0}}},
	} {
		c := &scriptConn{in: []byte(strings.Repeat("x", 5*MaxLineLen)), splits: tc.splits,
			now: time.Unix(1_800_000_000, 0), jump: time.Second}
		cfg := Config{Hostname: "script", Now: c.Now}.withDefaults()
		s := newSession(cfg, newFake(), nil, c, "192.0.2.1")
		for _, want := range tc.steps {
			_, n, err := s.readLine()
			if !isTimeout(err) || n != want.n {
				t.Fatalf("%v: readLine: %d octets, %v; want %d and a timeout", tc.splits, n, err, want.n)
			}
			if s.partLen != want.partLen || len(s.part) != want.kept || (want.kept == 0) != (s.part == nil) {
				t.Fatalf("%v: after %d octets: partLen %d, %d octets kept; want %d, %d", tc.splits, n, s.partLen, len(s.part), want.partLen, want.kept)
			}
		}
	}
}

// gateHandler is a slog handler that holds the first record with message
// msg: it reports it on reached and returns once release is closed or
// after wait.
type gateHandler struct {
	msg     string
	once    sync.Once
	reached chan struct{}
	release chan struct{}
	wait    time.Duration
}

func (h *gateHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *gateHandler) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h *gateHandler) WithGroup(string) slog.Handler            { return h }

func (h *gateHandler) Handle(_ context.Context, r slog.Record) error {
	if r.Message != h.msg {
		return nil
	}
	first := false
	h.once.Do(func() { first = true; close(h.reached) })
	if first {
		select {
		case <-h.release:
		case <-time.After(h.wait):
		}
	}
	return nil
}

// flagConn is a connection that takes every write and records Close.
type flagConn struct {
	closed atomic.Bool
}

func (c *flagConn) Read([]byte) (int, error)         { return 0, net.ErrClosed }
func (c *flagConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *flagConn) Close() error                     { c.closed.Store(true); return nil }
func (c *flagConn) LocalAddr() net.Addr              { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2525} }
func (c *flagConn) RemoteAddr() net.Addr             { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1} }
func (c *flagConn) SetDeadline(time.Time) error      { return nil }
func (c *flagConn) SetReadDeadline(time.Time) error  { return nil }
func (c *flagConn) SetWriteDeadline(time.Time) error { return nil }

// TestRefusalHelperBeforeClose (task 52b, review 52-2 N4): the helper
// answering a connection above the limit is added to the wait group
// before handle leaves the lock, so Close waits for it even when Close
// comes between the decision and the helper's start. The test reaches
// one point of that window: Close while handle logs the refusal; Close
// must not return before the helper has closed the connection. Between
// the Unlock and the log line no call goes through an interface, so a
// test cannot stop handle there: an Add placed right after the Unlock
// would pass (task 55, review 52b-2 2b-3; excluded by reading only).
func TestRefusalHelperBeforeClose(t *testing.T) {
	h := &gateHandler{msg: "smtp connection refused", reached: make(chan struct{}), release: make(chan struct{}),
		wait: 300 * time.Millisecond}
	defer close(h.release)
	s := NewServer(Config{MaxConns: 1, Logger: slog.New(h)}, newFake("info@x.example"))
	s.mu.Lock()
	s.total = 1 // the limit is reached
	s.mu.Unlock()
	c := &flagConn{}
	go s.handle(c)
	<-h.reached
	s.Close()
	if !c.closed.Load() {
		t.Fatal("Close returned before the helper for a refused connection ended")
	}
}
