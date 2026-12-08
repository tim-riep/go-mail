package smtpd

import (
	"errors"
	"net"
	"sync"
	"syscall"
	"time"
)

// limiter counts accepted mails per IP address over the last hour
// (5.1: at most 1,000 mails per hour and IP address).
type limiter struct {
	mu     sync.Mutex
	max    int
	memory int
	seen   map[string][]time.Time
}

func newLimiter(max, memory int) *limiter {
	return &limiter{max: max, memory: memory, seen: map[string][]time.Time{}}
}

func (l *limiter) prune(ip string, now time.Time) []time.Time {
	ts := l.seen[ip]
	i := 0
	for i < len(ts) && now.Sub(ts[i]) >= time.Hour {
		i++
	}
	ts = ts[i:]
	if len(ts) == 0 {
		delete(l.seen, ip)
		return nil
	}
	l.seen[ip] = ts
	return ts
}

// allow reports whether ip may send another mail now.
func (l *limiter) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	ts := l.prune(ip, now)
	if ts == nil && len(l.seen) >= l.memory {
		// Forget addresses whose hour has passed; if the table is still
		// full, fail closed (temporary error) rather than grow without
		// bound.
		for k := range l.seen {
			l.prune(k, now)
		}
		if len(l.seen) >= l.memory {
			return false
		}
	}
	return len(ts) < l.max
}

func (l *limiter) record(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ts := l.prune(ip, now)
	if len(ts) >= l.max {
		return
	}
	l.seen[ip] = append(ts, now)
}

// Server accepts SMTP connections.
type Server struct {
	cfg     Config
	backend Backend
	limiter *limiter

	mu     sync.Mutex
	total  int
	perIP  map[string]int
	ln     net.Listener
	conns  map[net.Conn]struct{}
	closed bool
	quit   chan struct{} // closed by Close: ends Serve's wait after an accept error
	wg     sync.WaitGroup
	refuse chan struct{} // bounds the goroutines answering refused connections
}

// maxRefusing bounds concurrent "421 too many connections" answers;
// beyond it a refused connection is closed without an answer.
const maxRefusing = 16

// NewServer returns a server with cfg (defaults for zero values).
func NewServer(cfg Config, b Backend) *Server {
	cfg = cfg.withDefaults()
	return &Server{cfg: cfg, backend: b, limiter: newLimiter(cfg.MaxMailsPerIP, cfg.RateMemory), perIP: map[string]int{}, conns: map[net.Conn]struct{}{},
		quit: make(chan struct{}), refuse: make(chan struct{}, maxRefusing)}
}

// ErrClosed is returned by Serve after Close.
var ErrClosed = errors.New("smtpd: server closed")

// Bounds of the wait after a failed accept, as in net/http: a process
// out of file descriptors (EMFILE) keeps serving once some are free.
const (
	minAcceptDelay = 5 * time.Millisecond
	maxAcceptDelay = time.Second
)

// Serve accepts connections on ln until Close and then returns ErrClosed.
// Other accept errors, such as EMFILE, do not end it: it waits, from
// minAcceptDelay doubling up to maxAcceptDelay, and logs each wait. Only
// a listener closed by someone else ends it with that error, as no
// accept can succeed any more.
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrClosed
	}
	s.ln = ln
	s.mu.Unlock()
	var delay time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return ErrClosed
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			delay = min(max(2*delay, minAcceptDelay), maxAcceptDelay)
			// The reason without the error text, which holds the
			// listening address.
			reason := "accept error"
			var errno syscall.Errno
			if errors.As(err, &errno) {
				reason = errno.Error()
			} else if isTimeout(err) {
				reason = "timeout"
			}
			s.cfg.Logger.Warn("smtp accept failed", "reason", reason, "retry", delay)
			t := time.NewTimer(delay)
			select {
			case <-t.C:
			case <-s.quit:
				t.Stop()
			}
			continue
		}
		delay = 0
		s.handle(c)
	}
}

func remoteIP(c net.Conn) string {
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		return a.IP.String()
	}
	host, _, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil {
		return c.RemoteAddr().String()
	}
	return host
}

func (s *Server) handle(c net.Conn) {
	ip := remoteIP(c)
	s.mu.Lock()
	if s.closed {
		// Accepted just before Close: no session and no answer.
		s.mu.Unlock()
		c.Close()
		return
	}
	if s.total >= s.cfg.MaxConns || s.perIP[ip] >= s.cfg.MaxConnsPerIP {
		// Answer without blocking the accept loop, with a bounded number
		// of helpers that Close waits for. The helper is added to wg
		// under mu while the server is open, so before Close can wait.
		helper := false
		select {
		case s.refuse <- struct{}{}:
			helper = true
			s.wg.Add(1)
		default:
		}
		s.mu.Unlock()
		s.cfg.Logger.Info("smtp connection refused", "status", 421, "reason", "connection limit")
		if !helper {
			c.Close()
			return
		}
		go func() {
			defer s.wg.Done()
			defer func() { <-s.refuse }()
			c.SetWriteDeadline(s.cfg.Now().Add(closeTimeout))
			c.Write([]byte("421 4.7.0 Too many connections, try again later\r\n"))
			c.Close()
		}()
		return
	}
	s.total++
	s.perIP[ip]++
	s.conns[c] = struct{}{}
	s.wg.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.wg.Done()
		defer func() {
			c.Close()
			s.mu.Lock()
			s.total--
			if s.perIP[ip]--; s.perIP[ip] <= 0 {
				delete(s.perIP, ip)
			}
			delete(s.conns, c)
			s.mu.Unlock()
		}()
		newSession(s.cfg, s.backend, s.limiter, c, ip).run()
	}()
}

// Close stops accepting, closes all connections and waits for the
// sessions to end. Deliveries in progress are aborted by their sessions.
func (s *Server) Close() error {
	s.mu.Lock()
	if !s.closed {
		close(s.quit)
	}
	s.closed = true
	var err error
	if s.ln != nil {
		err = s.ln.Close()
	}
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return err
}
