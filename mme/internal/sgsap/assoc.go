package sgsap

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/mme/internal/sctp"
)

// ErrDown is returned when the association to the VLR is not established.
var ErrDown = errors.New("sgsap: association to VLR is down")

// Association is the MME's SCTP association to one MSC/VLR. It connects
// (and reconnects) by itself and hands received messages to Handler.
type Association struct {
	Name    string
	Remote  net.IP
	Port    int
	Local   []net.IP
	Handler func(*Message)
	Log     *slog.Logger
	OnUp    func()

	mu   sync.Mutex
	conn *sctp.Conn
	up   atomic.Bool
	tx   atomic.Uint64
	rx   atomic.Uint64
}

// Up reports whether the association is established.
func (a *Association) Up() bool { return a.up.Load() }

// Counters returns messages sent and received.
func (a *Association) Counters() (tx, rx uint64) { return a.tx.Load(), a.rx.Load() }

// Run keeps the association up until ctx ends.
func (a *Association) Run(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		c, err := sctp.Dial(a.Local, a.Remote, a.Port, sctp.Config{OutStreams: 4, InStreams: 4}, 5*time.Second)
		if err != nil {
			a.Log.Debug("SGs association attempt failed", "vlr", a.Name, "err", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		backoff = time.Second
		a.mu.Lock()
		a.conn = c
		a.mu.Unlock()
		a.up.Store(true)
		a.Log.Info("SGs association up", "vlr", a.Name, "addr", net.JoinHostPort(a.Remote.String(), itoa(a.Port)))
		if a.OnUp != nil {
			a.OnUp()
		}
		done := make(chan struct{})
		go func() {
			select {
			case <-ctx.Done():
				c.Close()
			case <-done:
			}
		}()
		a.read(c)
		close(done)
		a.up.Store(false)
		a.mu.Lock()
		a.conn = nil
		a.mu.Unlock()
		c.Close()
		if ctx.Err() == nil {
			a.Log.Warn("SGs association down", "vlr", a.Name)
		}
	}
}

func (a *Association) read(c *sctp.Conn) {
	buf := make([]byte, 4096)
	for {
		n, _, err := c.ReadMsg(buf)
		if err != nil {
			return
		}
		m, err := Parse(append([]byte(nil), buf[:n]...))
		if err != nil {
			a.Log.Warn("undecodable SGsAP message", "vlr", a.Name, "err", err)
			continue
		}
		a.rx.Add(1)
		if a.Handler != nil {
			a.Handler(m)
		}
	}
}

// Send transmits a message; UE-specific messages use stream 1, others 0.
func (a *Association) Send(m *Message) error {
	a.mu.Lock()
	c := a.conn
	a.mu.Unlock()
	if c == nil {
		return ErrDown
	}
	stream := uint16(1)
	if m.Get(IEIMSI) == nil {
		stream = 0
	}
	if _, err := c.WriteMsg(m.Marshal(), stream, PPID); err != nil {
		return err
	}
	a.tx.Add(1)
	return nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
