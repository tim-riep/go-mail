package smtpd

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// scriptConn feeds a session the bytes of in and reports a timeout (as
// a net.Conn does at its read deadline) each time it reaches one of the
// offsets in splits; each timeout moves the clock on by jump. The
// session's clock is scriptConn.Now. Every Write records the write
// deadline set for it, relative to the clock, and clears it.
type scriptConn struct {
	in     []byte
	pos    int
	splits []int // ascending offsets into in
	now    time.Time
	jump   time.Duration
	out    bytes.Buffer

	writeDeadline time.Time
	writes        []scriptWrite
}

type scriptWrite struct {
	data     string
	deadline time.Duration // write deadline minus the clock; 0: none set
}

func (c *scriptConn) Now() time.Time { return c.now }

func (c *scriptConn) Read(p []byte) (int, error) {
	if len(c.splits) > 0 && c.splits[0] <= c.pos {
		c.splits = c.splits[1:]
		c.now = c.now.Add(c.jump)
		return 0, &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}
	}
	if c.pos >= len(c.in) {
		return 0, io.EOF
	}
	end := len(c.in)
	if len(c.splits) > 0 {
		end = c.splits[0]
	}
	n := copy(p, c.in[c.pos:end])
	c.pos += n
	return n, nil
}

func (c *scriptConn) Write(p []byte) (int, error) {
	w := scriptWrite{data: string(p)}
	if !c.writeDeadline.IsZero() {
		w.deadline = c.writeDeadline.Sub(c.now)
	}
	c.writes = append(c.writes, w)
	c.writeDeadline = time.Time{}
	return c.out.Write(p)
}

func (c *scriptConn) SetReadDeadline(time.Time) error    { return nil }
func (c *scriptConn) SetWriteDeadline(t time.Time) error { c.writeDeadline = t; return nil }

// codes returns the reply codes the session wrote (the last line of each
// reply).
func (c *scriptConn) codes() []string {
	var codes []string
	for _, l := range strings.Split(strings.TrimSuffix(c.out.String(), "\r\n"), "\r\n") {
		if len(l) >= 4 && l[3] == ' ' {
			codes = append(codes, l[:3])
		}
	}
	return codes
}

const dataPrefix = "EHLO a\r\nMAIL FROM:<a@b>\r\nRCPT TO:<info@x.example>\r\nDATA\r\n"

// runScript runs one session over parts: the client sends the parts in
// order, and between two parts its read times out at the end of a rate
// window of 200 ms (1,000 bytes per second: 200 bytes per window).
func runScript(t *testing.T, b Backend, parts ...string) *scriptConn {
	t.Helper()
	c := &scriptConn{now: time.Unix(1_800_000_000, 0), jump: 200 * time.Millisecond}
	for i, p := range parts {
		if i > 0 {
			c.splits = append(c.splits, len(c.in))
		}
		c.in = append(c.in, p...)
	}
	cfg := Config{Hostname: "script", RateWindow: 200 * time.Millisecond, Now: c.Now}.withDefaults()
	newSession(cfg, b, nil, c, "192.0.2.1").run()
	if len(c.splits) != 0 {
		t.Fatalf("session ended before the timeout at offset %d", c.splits[0])
	}
	return c
}

// body returns a delivered message without the Received header.
func body(t *testing.T, m []byte) string {
	t.Helper()
	for i := 0; i < 3; i++ {
		j := bytes.Index(m, []byte("\r\n"))
		if j < 0 {
			t.Fatalf("no Received header: %q", m)
		}
		m = m[j+2:]
	}
	return string(m)
}

// zLines is enough data for a rate window of runScript.
var zLines = strings.Repeat(strings.Repeat("z", 98)+"\r\n", 8)

// TestPartialLineAtWindowEnd (task 51 F1): the part of a line read
// before the timeout at the end of a rate window is kept.
func TestPartialLineAtWindowEnd(t *testing.T) {
	b := newFake("info@x.example")
	c := runScript(t, b, dataPrefix+zLines+"abc", "def\r\n.\r\nQUIT\r\n")
	if got := strings.Join(c.codes(), " "); got != "220 250 250 250 354 250 221" {
		t.Fatalf("replies %s: %q", got, c.out.String())
	}
	msgs := b.messages()
	if len(msgs) != 1 {
		t.Fatalf("%d messages", len(msgs))
	}
	if got, want := body(t, msgs[0]), zLines+"abcdef\r\n"; got != want {
		t.Fatalf("delivered %q, want %q", got, want)
	}
}

// TestPartialLineDot (task 51 F1): a "." that is the rest of a line
// split at a window end does not end DATA, and the body lines after it
// stay data, never commands.
func TestPartialLineDot(t *testing.T) {
	b := newFake("info@x.example")
	c := runScript(t, b, dataPrefix+zLines+"Regards", ".\r\nRSET\r\n.\r\nQUIT\r\n")
	if got := strings.Join(c.codes(), " "); got != "220 250 250 250 354 250 221" {
		t.Fatalf("replies %s: %q", got, c.out.String())
	}
	msgs := b.messages()
	if len(msgs) != 1 {
		t.Fatalf("%d messages", len(msgs))
	}
	if got, want := body(t, msgs[0]), zLines+"Regards.\r\nRSET\r\n"; got != want {
		t.Fatalf("delivered %q, want %q", got, want)
	}
}

// TestSteadyStream (task 51 F1): a sender streaming without a pause runs
// into the end of every window in the middle of a line; the message
// arrives intact. The splits fall on every offset within a line, the CR
// and LF included.
func TestSteadyStream(t *testing.T) {
	var data strings.Builder
	for i := 0; i < 400; i++ {
		data.WriteString(strings.Repeat(string(rune('a'+i%26)), 40) + "\r\n")
	}
	in := data.String()
	var parts []string
	// 211 bytes per window (at least 200), coprime to the 42 bytes of a
	// line.
	for len(in) > 211 {
		parts = append(parts, in[:211])
		in = in[211:]
	}
	parts = append(parts, in+".\r\nQUIT\r\n")
	parts[0] = dataPrefix + parts[0]
	b := newFake("info@x.example")
	c := runScript(t, b, parts...)
	if got := strings.Join(c.codes(), " "); got != "220 250 250 250 354 250 221" {
		t.Fatalf("replies %s", got)
	}
	msgs := b.messages()
	if len(msgs) != 1 || body(t, msgs[0]) != data.String() {
		t.Fatal("message corrupted")
	}
}

// TestSteadyStreamTCP is TestSteadyStream over a real connection: 37-byte
// chunks every 2 ms (about 18 KB/s, far above the minimum rate) across
// about five windows of 200 ms.
func TestSteadyStreamTCP(t *testing.T) {
	if testing.Short() {
		t.Skip("streams for about a second")
	}
	b := newFake("info@x.example")
	_, addr := startServer(t, Config{RateWindow: 200 * time.Millisecond}, b)
	c := dial(t, addr)
	c.begin("info@x.example")
	var body strings.Builder
	for i := 0; i < 400; i++ {
		body.WriteString(strings.Repeat(string(rune('a'+i%26)), 40) + "\r\n")
	}
	data := body.String()
	for i := 0; i < len(data); i += 37 {
		c.send(data[i:min(i+37, len(data))])
		time.Sleep(2 * time.Millisecond)
	}
	c.send(".\r\n")
	c.expect(250)
	if m := b.messages()[0]; !bytes.HasSuffix(m, []byte(data)) {
		t.Fatalf("message corrupted: %d bytes, want %d after the Received header", len(m), len(data))
	}
}

// TestLineLimitAcrossSplit (task 51 F1): the line length limit and the
// CRLF checks apply to the whole line, across a window end.
func TestLineLimitAcrossSplit(t *testing.T) {
	for _, tc := range []struct {
		name   string
		parts  []string
		code   string
		result string // delivered body; "" for none
	}{
		{"1000 octets", []string{zLines + strings.Repeat("x", 600), strings.Repeat("x", 398) + "\r\n.\r\n"},
			"250", zLines + strings.Repeat("x", 998) + "\r\n"},
		{"1001 octets", []string{zLines + strings.Repeat("x", 600), strings.Repeat("x", 399) + "\r\n.\r\n"}, "554", ""},
		{"too long before the split", []string{zLines + strings.Repeat("x", 1200), "x\r\n.\r\n"}, "554", ""},
		{"many splits", []string{zLines + strings.Repeat("x", 400), strings.Repeat("x", 400), strings.Repeat("x", 400), "x\r\n.\r\n"}, "554", ""},
		{"CRLF split", []string{zLines + "ab\r", "\n.\r\n"}, "250", zLines + "ab\r\n"},
		{"bare CR across the split", []string{zLines + "ab\r", "c\r\n.\r\n"}, "554", ""},
		{"bare LF after the split", []string{zLines + "ab", "\n.\r\n"}, "554", ""},
		{"dot split from LF", []string{zLines + ".", "\n.\r\n"}, "554", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newFake("info@x.example")
			parts := append([]string(nil), tc.parts...)
			parts[0] = dataPrefix + parts[0]
			parts[len(parts)-1] += "QUIT\r\n"
			c := runScript(t, b, parts...)
			if got, want := strings.Join(c.codes(), " "), "220 250 250 250 354 "+tc.code+" 221"; got != want {
				t.Fatalf("replies %s, want %s: %q", got, want, c.out.String())
			}
			msgs := b.messages()
			if tc.result == "" {
				if len(msgs) != 0 || b.aborted != 1 {
					t.Fatalf("%d messages delivered, %d aborted", len(msgs), b.aborted)
				}
				return
			}
			if len(msgs) != 1 || body(t, msgs[0]) != tc.result {
				t.Fatalf("delivered %q", msgs)
			}
		})
	}
}

// FuzzDataSplit is FuzzData with read timeouts at the end of a rate
// window at arbitrary offsets of the body (gaps gives the distances). The
// delivered message must still be exactly the reference unstuffing.
func FuzzDataSplit(f *testing.F) {
	for _, s := range []string{
		"a\r\n.\r\n", "..\r\n...\r\n.x\r\n\r\n.\r\n", "a\n.\r\n.\r\n", "a\rb\r\n.\r\n", "no end",
		strings.Repeat("x", 999) + "\r\n.\r\n", strings.Repeat("x", 1000) + "\r\n.\r\n", ".\r\n",
		"Regards.\r\nRSET\r\n.\r\n",
	} {
		f.Add([]byte(s), []byte{0, 1, 2, 3, 4, 5, 6, 7})
		f.Add([]byte(s), []byte{6, 0, 0, 30})
	}
	f.Fuzz(func(t *testing.T, body, gaps []byte) {
		c := &scriptConn{in: append([]byte(dataPrefix), body...), now: time.Unix(1_800_000_000, 0), jump: time.Second}
		// At least one byte between two timeouts: with 1 byte per second
		// over a window of a second, every window has enough data.
		pos := len(dataPrefix)
		for _, g := range gaps {
			pos += int(g%32) + 1
			if pos >= len(c.in) {
				break
			}
			c.splits = append(c.splits, pos)
		}
		b := newFake("info@x.example")
		cfg := Config{Hostname: "fuzz", MaxSize: 4096, MaxRecipients: 5, MinRate: 1, RateWindow: time.Second,
			DataTimeout: 1000 * time.Hour, Now: c.Now}.withDefaults()
		newSession(cfg, b, newLimiter(3, 4), c, "192.0.2.1").run()
		want, _, ok := unstuff(body)
		if ok && len(want) <= 4096 {
			if len(b.committed) != 1 {
				t.Fatalf("valid body not delivered (%d messages): %q", len(b.committed), c.out.String())
			}
			got := b.committed[0]
			for i := 0; i < 3; i++ {
				got = got[bytes.Index(got, []byte("\r\n"))+2:]
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("delivered %q, want %q", got, want)
			}
		} else if len(b.committed) > 0 && !ok {
			t.Fatalf("invalid body delivered")
		}
	})
}

// TestReplyWriteDeadlines (task 51 F2): every write of a reply, EHLO and
// the 421 at a timeout included, has a fresh write deadline:
// CommandTimeout for a reply in the session, closeTimeout for the last
// one.
func TestReplyWriteDeadlines(t *testing.T) {
	b := newFake("info@x.example")
	// The command timeout after NOOP.
	c := runScript(t, b, "EHLO a\r\nHELO a\r\nNOOP\r\n", "")
	// QUIT, and a timeout in DATA with too little data (1 octet, 200
	// required per window: 421 Data rate too low).
	c2 := runScript(t, b, "EHLO a\r\nQUIT\r\n")
	c3 := runScript(t, b, dataPrefix+"x", "")
	for _, c := range []*scriptConn{c, c2, c3} {
		for _, w := range c.writes {
			want := DefaultCommandTimeout
			if strings.HasPrefix(w.data, "421") || strings.HasPrefix(w.data, "221") {
				want = closeTimeout
			}
			if w.deadline != want {
				t.Errorf("write %q: deadline %v, want %v", w.data, w.deadline, want)
			}
		}
	}
	if len(c.writes) != 5 || len(c2.writes) != 3 || len(c3.writes) != 6 {
		t.Fatalf("writes: %d %d %d", len(c.writes), len(c2.writes), len(c3.writes))
	}
	if !strings.HasPrefix(c.writes[1].data, "250-") || !strings.HasPrefix(c3.writes[5].data, "421") {
		t.Fatalf("EHLO or 421 not written: %q %q", c.writes[1].data, c3.writes[5].data)
	}
}

// smallSendListener gives each accepted connection the smallest send
// buffer the kernel allows, so that a session whose replies are not read
// is stuck in a write after a few kilobytes, however loaded the host.
// Accept waits until gate is closed; each accepted connection is sent
// on conns (buffered), its Close closes closed.
type smallSendListener struct {
	net.Listener
	gate  chan struct{}
	conns chan *closeConn
}

func (l smallSendListener) Accept() (net.Conn, error) {
	<-l.gate
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	c.(*net.TCPConn).SetWriteBuffer(1)
	cc := &closeConn{Conn: c, closed: make(chan struct{})}
	select {
	case l.conns <- cc:
	default:
	}
	return cc, nil
}

type closeConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *closeConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// TestClientNotReading (task 51 F2): a client that sends commands and
// never reads the replies loses its session once a reply cannot be
// written within the command timeout; Close is not needed.
//
// The client writes 30 KB of NOOP before the server accepts the
// connection: they wait in the server's receive buffer when the session
// starts, and the replies to a fraction of them fill the small buffers
// on the way back. The session is stuck in a write without the client
// having to run again, and it never waits for a command, so a read
// timeout (client descheduled under load) cannot end it in place of the
// write deadline (task 52b, review 52-2 N2; task 55, review 52b-2 2b-1).
// Without the write deadline it would stay stuck until Close.
//
// The receive buffer of the client is made small before the connection
// is set up (smallRecvControl, where available): on Linux the buffers
// then take about 5 KB of the 70 KB of replies, not about 34 KB as with
// SetReadBuffer after Dial alone (task 55b, review 55-1 H1).
func TestClientNotReading(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := smallSendListener{Listener: ln, gate: make(chan struct{}), conns: make(chan *closeConn, 1)}
	s := NewServer(Config{CommandTimeout: time.Second}, newFake("info@x.example"))
	go s.Serve(l)
	t.Cleanup(func() { s.Close() })
	accept := sync.OnceFunc(func() { close(l.gate) })
	t.Cleanup(accept)
	d := net.Dialer{Control: smallRecvControl}
	c, err := d.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.(*net.TCPConn).SetReadBuffer(1)
	c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte(strings.Repeat("NOOP\r\n", 5000))); err != nil {
		t.Fatal(err)
	}
	accept()
	select {
	case sc := <-l.conns:
		select {
		case <-sc.closed:
		case <-time.After(15 * time.Second):
			t.Fatal("a session whose client does not read is still held")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("not accepted")
	}
	// The session has let go of its place.
	deadline := time.Now().Add(5 * time.Second)
	for {
		s.mu.Lock()
		n := s.total
		s.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d sessions after the connection was closed", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type emfileListener struct {
	net.Listener
	fail   int32 // number of accepts that fail with EMFILE; <0: all
	calls  atomic.Int32
	closed atomic.Bool
}

func (l *emfileListener) Accept() (net.Conn, error) {
	n := l.calls.Add(1)
	if l.closed.Load() {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: net.ErrClosed}
	}
	if l.fail < 0 || n <= l.fail {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Addr: l.Listener.Addr(), Err: os.NewSyscallError("accept4", syscall.EMFILE)}
	}
	return l.Listener.Accept()
}

func (l *emfileListener) Close() error {
	l.closed.Store(true)
	return l.Listener.Close()
}

// syncBuffer is a log destination for concurrent writers.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestAcceptEMFILE (task 51 F3): accept errors such as EMFILE do not end
// Serve; it waits, logs without the address and then serves again. Only
// Close ends it.
func TestAcceptEMFILE(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var logs syncBuffer
	s := NewServer(Config{Logger: slog.New(slog.NewTextHandler(&logs, nil))}, newFake("info@x.example"))
	done := make(chan error, 1)
	go func() { done <- s.Serve(&emfileListener{Listener: ln, fail: 3}) }()
	c := dial(t, ln.Addr().String()) // expects 220
	c.cmd("QUIT", 221)
	select {
	case err := <-done:
		t.Fatalf("Serve returned: %v", err)
	default:
	}
	out := logs.String()
	if strings.Count(out, "smtp accept failed") != 3 || !strings.Contains(out, `reason="too many open files"`) ||
		!strings.Contains(out, "retry=5ms") || !strings.Contains(out, "retry=20ms") {
		t.Fatalf("log: %s", out)
	}
	if strings.Contains(out, "127.0.0.1") {
		t.Fatalf("log names an address: %s", out)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrClosed) {
		t.Fatalf("Serve after Close: %v", err)
	}
}

// TestAcceptBackoff: under lasting accept errors Serve waits longer each
// time, up to a second, and Close ends the wait at once.
func TestAcceptBackoff(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &emfileListener{Listener: ln, fail: -1}
	s := NewServer(Config{}, newFake("info@x.example"))
	done := make(chan error, 1)
	go func() { done <- s.Serve(l) }()
	// Accepts at 0, 5, 15, 35, 75, 155, 315, 635 and 1275 ms: at most 9
	// in the first 1.3 s (and not one every few milliseconds). Serve then
	// waits a second.
	time.Sleep(1300 * time.Millisecond)
	if n := l.calls.Load(); n < 3 || n > 9 {
		t.Fatalf("%d accepts in 1.3 s", n)
	}
	start := time.Now()
	s.Close()
	if err := <-done; !errors.Is(err, ErrClosed) {
		t.Fatalf("Serve after Close: %v", err)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("Close took %v to end the wait", d)
	}
}

// TestServeListenerClosedElsewhere: a listener closed by someone else
// can never accept again; Serve returns its error instead of retrying.
func TestServeListenerClosedElsewhere(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(Config{}, newFake("info@x.example"))
	defer s.Close()
	ln.Close()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ln) }()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve retries on a closed listener")
	}
}

type panicBackend struct{ *fakeBackend }

func (p panicBackend) Begin(s Session, from string, rcpts []string) (Delivery, error) {
	d, err := p.fakeBackend.Begin(s, from, rcpts)
	if err != nil {
		return nil, err
	}
	return &panicDelivery{fakeDelivery: d.(*fakeDelivery)}, nil
}

// panicDelivery panics in its second Write (the first line of data) or,
// with inCommit, in Commit.
type panicDelivery struct {
	*fakeDelivery
	inCommit bool
}

func (p *panicDelivery) Write(b []byte) (int, error) {
	if p.buf.Len() > 0 && !p.inCommit {
		panic("backend bug in Write")
	}
	return p.fakeDelivery.Write(b)
}

func (p *panicDelivery) Commit() error {
	if p.inCommit {
		panic("backend bug in Commit")
	}
	return p.fakeDelivery.Commit()
}

type panicCommitBackend struct{ *fakeBackend }

func (p panicCommitBackend) Begin(s Session, from string, rcpts []string) (Delivery, error) {
	d, err := p.fakeBackend.Begin(s, from, rcpts)
	if err != nil {
		return nil, err
	}
	return &panicDelivery{fakeDelivery: d.(*fakeDelivery), inCommit: true}, nil
}

// TestPanicAbortsDelivery (task 51 F4): a panic in the DATA phase aborts
// the delivery Begin opened; run contains the panic and ends the session
// without an answer. A panic inside Commit leaves the delivery to the
// backend's recovery.
func TestPanicAbortsDelivery(t *testing.T) {
	b := newFake("info@x.example")
	c := runScript(t, panicBackend{b}, dataPrefix+"Subject: x\r\n\r\nbody\r\n.\r\nQUIT\r\n")
	if got := strings.Join(c.codes(), " "); got != "220 250 250 250 354" {
		t.Fatalf("replies %s", got)
	}
	if len(b.messages()) != 0 || b.aborted != 1 {
		t.Fatalf("after a panic in Write: %d messages, aborted %d times, want once", len(b.messages()), b.aborted)
	}
	b2 := newFake("info@x.example")
	runScript(t, panicCommitBackend{b2}, dataPrefix+"body\r\n.\r\nQUIT\r\n")
	if len(b2.messages()) != 0 || b2.aborted != 0 {
		t.Fatalf("after a panic in Commit: %d messages, aborted %d times, want none", len(b2.messages()), b2.aborted)
	}
}

// TestPanicAbortsDeliveryTCP is TestPanicAbortsDelivery through the
// server.
func TestPanicAbortsDeliveryTCP(t *testing.T) {
	b := newFake("info@x.example")
	s, addr := startServer(t, Config{}, panicBackend{b})
	c := dial(t, addr)
	c.begin("info@x.example")
	c.send("Subject: x\r\n\r\nbody\r\n.\r\n")
	if code, _ := c.reply(); code != 0 {
		t.Fatalf("expected a closed connection, got %d", code)
	}
	s.Close() // waits for the session
	if b.aborted != 1 {
		t.Fatalf("aborted %d times, want 1", b.aborted)
	}
}

// TestHandleAfterClose (task 51 F5): a connection accepted just before
// Close is closed without an answer and without a helper that Close
// would no longer wait for.
func TestHandleAfterClose(t *testing.T) {
	s := NewServer(Config{MaxConns: 1}, newFake("info@x.example"))
	s.Close()
	client, server := net.Pipe()
	defer client.Close()
	s.handle(server)
	client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if b, err := io.ReadAll(client); err != nil || len(b) != 0 {
		t.Fatalf("after Close the connection got %q, %v", b, err)
	}
}

// TestCloseDuringRefusals (task 51 F5): Close while connections above the
// limit arrive; run with -race. Once Close has returned, no helper of the
// server runs any more.
func TestCloseDuringRefusals(t *testing.T) {
	for i := 0; i < 5; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		s := NewServer(Config{MaxConns: 1, MaxConnsPerIP: 1}, newFake("info@x.example"))
		served := make(chan error, 1)
		go func() { served <- s.Serve(ln) }()
		hold := dial(t, addr)
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for j := 0; j < 8; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					c, err := net.Dial("tcp", addr)
					if err != nil {
						continue
					}
					c.SetReadDeadline(time.Now().Add(time.Second))
					bufio.NewReader(c).ReadString('\n')
					c.Close()
				}
			}()
		}
		time.Sleep(30 * time.Millisecond)
		s.Close()
		<-served
		buf := make([]byte, 1<<20)
		st := string(buf[:runtime.Stack(buf, true)])
		close(stop)
		wg.Wait()
		hold.c.Close()
		if strings.Contains(st, "smtpd.(*Server).handle.func") {
			t.Fatalf("a helper of the server runs after Close:\n%s", st)
		}
	}
}
