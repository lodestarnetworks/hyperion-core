package gtpv2

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// ErrTimeout is returned when a request exhausts its retransmissions.
var ErrTimeout = errors.New("gtpv2: request timed out")

// Handler processes an incoming request. It may return a response (sent
// immediately) or nil and reply later with Conn.Reply.
type Handler func(peer *net.UDPAddr, req *Message) *Message

// PathEvent reports peer state changes.
type PathEvent struct {
	Peer       net.IP
	Up         bool
	Restarted  bool
	OldCounter int
	NewCounter int
}

// PathState is a monitoring snapshot of one GTP-C peer.
type PathState struct {
	LastEchoResponse time.Time `json:"last_echo_response"` // peer-specific response to our latest successful Echo transaction
	Peer             string    `json:"peer"`
	Up               bool      `json:"up"`
	Recovery         int       `json:"recovery"`
	LastSeen         time.Time `json:"last_seen"`
	Restarts         int       `json:"restarts"`
	EchoFailure      int       `json:"echo_failures"`
}

type pendingReq struct {
	ch   chan *Message
	peer string
}

type dupKey struct {
	peer string
	seq  uint32
}

type dupEntry struct {
	resp []byte
	to   *net.UDPAddr
	at   time.Time
}

// Conn is a GTPv2-C UDP endpoint.
type Conn struct {
	pc      *net.UDPConn
	log     *slog.Logger
	restart atomic.Uint32
	T3      time.Duration
	N3      int
	handler Handler
	OnPath  func(PathEvent)

	seq     atomic.Uint32
	mu      sync.Mutex
	pending map[uint32]*pendingReq
	seen    map[dupKey]*dupEntry
	paths   map[string]*PathState
	acks    map[dupKey]chan *Message // awaited triggered acknowledgements
	sent    map[dupKey]*dupEntry     // acknowledgements we sent, for duplicates

	TxCount, RxCount, Retransmits, Timeouts atomic.Uint64
}

// Listen opens a GTP-C endpoint on addr ("ip:port").
func Listen(addr string, restart uint8, h Handler, log *slog.Logger) (*Conn, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	pc, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	// Large buffers absorb signalling bursts (mass re-attach after an
	// outage); the kernel caps them at net.core.{r,w}mem_max.
	_ = pc.SetReadBuffer(8 << 20)
	_ = pc.SetWriteBuffer(8 << 20)
	c := &Conn{pc: pc, log: log, T3: 3 * time.Second, N3: 3, handler: h,
		pending: map[uint32]*pendingReq{}, seen: map[dupKey]*dupEntry{}, paths: map[string]*PathState{},
		acks: map[dupKey]chan *Message{}, sent: map[dupKey]*dupEntry{}}
	c.restart.Store(uint32(restart))
	c.seq.Store(rand.Uint32() & 0x7fffff)
	return c, nil
}

// SetRestart changes the local restart counter advertised in Recovery IEs.
func (c *Conn) SetRestart(v uint8) { c.restart.Store(uint32(v)) }

// RestartCounter returns the local restart counter.
func (c *Conn) RestartCounter() uint8 { return uint8(c.restart.Load()) }

// SetHandler installs the request handler.
func (c *Conn) SetHandler(h Handler) { c.handler = h }

// LocalAddr returns the bound address.
func (c *Conn) LocalAddr() *net.UDPAddr { return c.pc.LocalAddr().(*net.UDPAddr) }

// Close closes the socket.
func (c *Conn) Close() error { return c.pc.Close() }

// NextSeq returns a fresh 24-bit sequence number.
func (c *Conn) NextSeq() uint32 { return c.seq.Add(1) & 0xffffff }

// Paths returns path monitoring snapshots.
func (c *Conn) Paths() []PathState {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]PathState, 0, len(c.paths))
	for _, p := range c.paths {
		out = append(out, *p)
	}
	return out
}

// PathUp reports whether the peer is currently considered reachable
// (unknown peers are optimistic).
func (c *Conn) PathUp(ip net.IP) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.paths[ip.String()]
	return !ok || p.Up
}

func (c *Conn) path(ip net.IP) *PathState {
	k := ip.String()
	p, ok := c.paths[k]
	if !ok {
		p = &PathState{Peer: k, Up: true, Recovery: -1}
		c.paths[k] = p
	}
	return p
}

func (c *Conn) noteAlive(ip net.IP, recovery int) {
	var ev *PathEvent
	c.mu.Lock()
	p := c.path(ip)
	p.LastSeen = time.Now()
	if !p.Up {
		p.Up = true
		ev = &PathEvent{Peer: ip, Up: true}
	}
	if recovery >= 0 {
		if p.Recovery >= 0 && p.Recovery != recovery {
			p.Restarts++
			ev = &PathEvent{Peer: ip, Up: true, Restarted: true, OldCounter: p.Recovery, NewCounter: recovery}
		}
		p.Recovery = recovery
	}
	c.mu.Unlock()
	if ev != nil && c.OnPath != nil {
		c.OnPath(*ev)
	}
}

func (c *Conn) noteDown(ip net.IP) {
	var fire bool
	c.mu.Lock()
	p := c.path(ip)
	p.EchoFailure++
	if p.Up {
		p.Up = false
		fire = true
	}
	c.mu.Unlock()
	if fire && c.OnPath != nil {
		c.OnPath(PathEvent{Peer: ip, Up: false})
	}
}

func recoveryOf(m *Message) int {
	if r := m.Find(IERecovery, 0); r != nil && len(r.Data) > 0 {
		return int(r.Data[0])
	}
	return -1
}

// Serve runs the receive loop until ctx is cancelled.
func (c *Conn) Serve(ctx context.Context) {
	go func() {
		<-ctx.Done()
		c.pc.Close()
	}()
	go c.janitor(ctx)
	buf := make([]byte, 65535)
	for {
		n, peer, err := c.pc.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		c.RxCount.Add(1)
		m, err := Parse(buf[:n])
		if err != nil {
			c.log.Debug("gtpv2: undecodable datagram", "peer", peer, "err", err)
			continue
		}
		if m.Type == ContextAcknowledge {
			// A triggered reply to our Context Response: it reuses the
			// Context Request's sequence number, so it must bypass the
			// duplicate-request cache.
			c.mu.Lock()
			w := c.acks[dupKey{peer.String(), m.Seq}]
			c.mu.Unlock()
			if w != nil {
				c.noteAlive(peer.IP, recoveryOf(m))
				select {
				case w <- m:
				default:
				}
			}
			continue
		}
		if IsResponse(m.Type) {
			c.mu.Lock()
			p := c.pending[m.Seq]
			var again []byte
			if p == nil {
				if d := c.sent[dupKey{peer.String(), m.Seq}]; d != nil {
					again = d.resp
				}
			}
			c.mu.Unlock()
			if p != nil && p.peer == peer.String() {
				c.noteAlive(peer.IP, recoveryOf(m))
				select {
				case p.ch <- m:
				default:
				}
			} else if again != nil {
				c.write(again, peer) // peer missed our acknowledgement
			}
			continue
		}
		c.noteAlive(peer.IP, recoveryOf(m))
		if m.Type == EchoRequest {
			rsp := New(EchoResponse, 0, false, Recovery(c.RestartCounter()))
			rsp.Seq = m.Seq
			c.write(rsp.Marshal(), peer)
			continue
		}
		key := dupKey{peer.String(), m.Seq}
		c.mu.Lock()
		if d, ok := c.seen[key]; ok {
			resp := d.resp
			c.mu.Unlock()
			if resp != nil {
				c.write(resp, peer)
			}
			continue
		}
		c.seen[key] = &dupEntry{at: time.Now(), to: peer}
		c.mu.Unlock()
		if c.handler == nil {
			continue
		}
		go func(m *Message, peer *net.UDPAddr) {
			if rsp := c.handler(peer, m); rsp != nil {
				c.Reply(peer, m, rsp)
			}
		}(m, peer)
	}
}

// Reply sends rsp as the answer to req (copying its sequence number) and
// caches it for duplicate requests.
func (c *Conn) Reply(peer *net.UDPAddr, req, rsp *Message) {
	rsp.Seq = req.Seq
	b := rsp.Marshal()
	c.mu.Lock()
	if d, ok := c.seen[dupKey{peer.String(), req.Seq}]; ok {
		d.resp = b
	}
	c.mu.Unlock()
	c.write(b, peer)
}

func (c *Conn) write(b []byte, peer *net.UDPAddr) {
	c.TxCount.Add(1)
	if _, err := c.pc.WriteToUDP(b, peer); err != nil {
		c.log.Debug("gtpv2: send failed", "peer", peer, "err", err)
	}
}

func (c *Conn) janitor(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cutoff := time.Now().Add(-time.Duration(c.N3+2) * c.T3 * 2)
			c.mu.Lock()
			for k, d := range c.seen {
				if d.at.Before(cutoff) {
					delete(c.seen, k)
				}
			}
			for k, d := range c.sent {
				if d.at.Before(cutoff) {
					delete(c.sent, k)
				}
			}
			c.mu.Unlock()
		}
	}
}

// Request sends m to peer and waits for the response, retransmitting every
// T3 up to N3 times.
func (c *Conn) Request(ctx context.Context, peer *net.UDPAddr, m *Message) (*Message, error) {
	m.Seq = c.NextSeq()
	p := &pendingReq{ch: make(chan *Message, 1), peer: peer.String()}
	c.mu.Lock()
	c.pending[m.Seq] = p
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, m.Seq)
		c.mu.Unlock()
	}()
	b := m.Marshal()
	for attempt := 0; attempt <= c.N3; attempt++ {
		if attempt > 0 {
			c.Retransmits.Add(1)
		}
		c.write(b, peer)
		t := time.NewTimer(c.T3)
		select {
		case rsp := <-p.ch:
			t.Stop()
			return rsp, nil
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
	c.Timeouts.Add(1)
	c.noteDown(peer.IP)
	return nil, ErrTimeout
}

// ReplyAwaitAck answers req with rsp and waits for the peer's triggered
// acknowledgement (Context Acknowledge, TS 29.274 7.3.7), retransmitting rsp
// every T3 up to N3 times.
func (c *Conn) ReplyAwaitAck(ctx context.Context, peer *net.UDPAddr, req, rsp *Message) (*Message, error) {
	key := dupKey{peer.String(), req.Seq}
	ch := make(chan *Message, 1)
	c.mu.Lock()
	c.acks[key] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.acks, key)
		c.mu.Unlock()
	}()
	rsp.Seq = req.Seq
	b := rsp.Marshal()
	c.mu.Lock()
	if d, ok := c.seen[key]; ok {
		d.resp = b
	}
	c.mu.Unlock()
	for attempt := 0; attempt <= c.N3; attempt++ {
		if attempt > 0 {
			c.Retransmits.Add(1)
		}
		c.write(b, peer)
		t := time.NewTimer(c.T3)
		select {
		case a := <-ch:
			t.Stop()
			return a, nil
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
	c.Timeouts.Add(1)
	return nil, ErrTimeout
}

// Acknowledge sends a triggered acknowledgement (e.g. Context Acknowledge)
// for the response rsp and remembers it so a retransmitted response is
// acknowledged again.
func (c *Conn) Acknowledge(peer *net.UDPAddr, rsp, ack *Message) {
	ack.Seq = rsp.Seq
	b := ack.Marshal()
	c.mu.Lock()
	c.sent[dupKey{peer.String(), rsp.Seq}] = &dupEntry{resp: b, to: peer, at: time.Now()}
	c.mu.Unlock()
	c.write(b, peer)
}

// Send transmits a message without waiting (indications).
func (c *Conn) Send(peer *net.UDPAddr, m *Message) {
	if m.Seq == 0 {
		m.Seq = c.NextSeq()
	}
	c.write(m.Marshal(), peer)
}

// Monitor sends periodic Echo Requests to peer until ctx ends.
func (c *Conn) Monitor(ctx context.Context, peer *net.UDPAddr, interval time.Duration) {
	if interval <= 0 {
		interval = 60 * time.Second
	}
	for {
		reply, err := c.Request(ctx, peer, New(EchoRequest, 0, false, Recovery(c.RestartCounter())))
		if err == nil && reply.Type == EchoResponse && reply.Find(IERecovery, 0) != nil && len(reply.Find(IERecovery, 0).Data) == 1 {
			c.mu.Lock()
			c.path(peer.IP).LastEchoResponse = time.Now()
			c.mu.Unlock()
		}
		if err != nil && ctx.Err() == nil {
			c.log.Warn("gtpv2: echo failed", "peer", peer, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}
