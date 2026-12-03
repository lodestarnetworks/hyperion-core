package diameter

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/mme/internal/sctp"
)

// Identity is the local Diameter node identity advertised in CER/CEA.
type Identity struct {
	OriginHost  string
	OriginRealm string
	HostIPs     []net.IP
	ProductName string
	VendorID    uint32
	Firmware    uint32
	StateID     uint32
	Apps        []uint32 // 3GPP vendor-specific auth applications (e.g. AppS6a)
}

// Handler serves an incoming application request and returns the answer.
type Handler func(c *Conn, req *Message) *Message

// Errors.
var (
	ErrClosed  = errors.New("diameter: connection closed")
	ErrNoPeer  = errors.New("diameter: no open peer for destination")
	ErrTimeout = errors.New("diameter: request timed out")
)

type transport interface {
	Read() ([]byte, error)
	Write([]byte) error
	Close() error
	RemoteAddr() net.Addr
}

type tcpTransport struct {
	c   net.Conn
	r   *bufio.Reader
	wmu sync.Mutex
}

func (t *tcpTransport) Read() ([]byte, error) { return ReadMessage(t.r) }
func (t *tcpTransport) Write(b []byte) error {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	_ = t.c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := t.c.Write(b)
	return err
}
func (t *tcpTransport) Close() error         { return t.c.Close() }
func (t *tcpTransport) RemoteAddr() net.Addr { return t.c.RemoteAddr() }

type sctpTransport struct {
	c   *sctp.Conn
	buf []byte
}

func (t *sctpTransport) Read() ([]byte, error) {
	n, _, err := t.c.ReadMsg(t.buf)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), t.buf[:n]...), nil
}
func (t *sctpTransport) Write(b []byte) error {
	_, err := t.c.WriteMsg(b, 0, sctp.PPIDDiameter)
	return err
}
func (t *sctpTransport) Close() error         { return t.c.Close() }
func (t *sctpTransport) RemoteAddr() net.Addr { return t.c.RemoteAddr() }

var e2eCounter = func() *atomic.Uint32 {
	var c atomic.Uint32
	c.Store(uint32(time.Now().Unix())<<20 | rand.Uint32()&0xfffff)
	return &c
}()

// Conn is one Diameter transport connection.
type Conn struct {
	t                     transport
	id                    *Identity
	handler               Handler
	log                   *slog.Logger
	PeerHost              string
	PeerApps              []uint32 // observed capabilities in CEA
	PeerRealm             string
	directSMSCCEAReady    chan struct{}               // fences TFRs pipelined directly behind the outbound CEA
	directSMSCDestination atomic.Pointer[Destination] // published only after the configured outbound peer answers CER
	passiveSLg            bool                        // peer already admitted by its TCP source and CER identity

	mu      sync.Mutex
	pending map[uint32]chan *Message
	hbh     atomic.Uint32
	closed  chan struct{}
	once    sync.Once
	lastRx  atomic.Int64
	open    atomic.Bool
}

func newConn(t transport, id *Identity, h Handler, log *slog.Logger) *Conn {
	c := &Conn{t: t, id: id, handler: h, log: log, pending: map[uint32]chan *Message{}, closed: make(chan struct{})}
	c.hbh.Store(rand.Uint32())
	c.lastRx.Store(time.Now().UnixNano())
	return c
}

// RemoteAddr returns the transport peer address.
func (c *Conn) RemoteAddr() net.Addr { return c.t.RemoteAddr() }

// Done is closed when the connection ends.
func (c *Conn) Done() <-chan struct{} { return c.closed }

// Close terminates the connection.
func (c *Conn) Close() {
	c.once.Do(func() {
		close(c.closed)
		c.t.Close()
		c.mu.Lock()
		for k, ch := range c.pending {
			close(ch)
			delete(c.pending, k)
		}
		c.mu.Unlock()
	})
}

// Request sends a request and waits for its answer.
func (c *Conn) Request(ctx context.Context, m *Message) (*Message, error) {
	m.HBH = c.hbh.Add(1)
	if m.E2E == 0 {
		m.E2E = e2eCounter.Add(1)
	}
	ch := make(chan *Message, 1)
	c.mu.Lock()
	c.pending[m.HBH] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, m.HBH)
		c.mu.Unlock()
	}()
	if err := c.t.Write(m.Marshal()); err != nil {
		c.Close()
		return nil, fmt.Errorf("diameter write: %w", err)
	}
	select {
	case a, ok := <-ch:
		if !ok {
			return nil, ErrClosed
		}
		return a, nil
	case <-ctx.Done():
		return nil, ErrTimeout
	case <-c.closed:
		return nil, ErrClosed
	}
}

func (c *Conn) originAVPs() []*AVP {
	return []*AVP{Str(AVPOriginHost, 0, c.id.OriginHost), Str(AVPOriginRealm, 0, c.id.OriginRealm)}
}

func (c *Conn) send(m *Message) {
	if err := c.t.Write(m.Marshal()); err != nil {
		c.Close()
	}
}

// capabilities appends the CER/CEA capability AVPs.
func (c *Conn) capabilities(m *Message) {
	m.Add(c.originAVPs()...)
	for _, ip := range c.id.HostIPs {
		m.Add(Address(AVPHostIPAddress, 0, ip))
	}
	m.Add(U32(AVPVendorID, 0, c.id.VendorID), Str(AVPProductName, 0, c.id.ProductName).NotMandatory(),
		U32(AVPOriginStateID, 0, c.id.StateID), U32(AVPSupportedVendorID, 0, Vendor3GPP))
	for _, app := range c.id.Apps {
		m.Add(U32(AVPAuthApplicationID, 0, app))
		m.Add(Group(AVPVendorSpecificAppID, 0, U32(AVPVendorID, 0, Vendor3GPP), U32(AVPAuthApplicationID, 0, app)))
	}
	m.Add(U32(AVPFirmwareRevision, 0, c.id.Firmware).NotMandatory())
}

func (c *Conn) serve() {
	defer c.Close()
	for {
		b, err := c.t.Read()
		if err != nil {
			return
		}
		c.lastRx.Store(time.Now().UnixNano())
		m, err := Parse(b)
		if err != nil {
			c.log.Warn("diameter: undecodable message", "peer", c.t.RemoteAddr(), "err", err)
			continue
		}
		if !m.IsRequest() {
			c.mu.Lock()
			ch := c.pending[m.HBH]
			if ch != nil {
				// Remove before delivering: a concurrent Close or duplicate answer
				// must never send to a closed or already-filled channel.
				delete(c.pending, m.HBH)
				ch <- m
			}
			c.mu.Unlock()
			if ch != nil && m.Code == CmdCER && c.directSMSCCEAReady != nil {
				select {
				case <-c.directSMSCCEAReady:
				case <-c.closed:
					return
				}
			}
			continue
		}
		if c.passiveSLg {
			m.pinnedGMLC = true
			if !matchesIdentity(m, c.PeerHost, c.PeerRealm) || m.Code == CmdCER {
				return
			}
			if m.Code == CmdDWR || m.Code == CmdDPR {
				if m.App != AppCommon {
					return
				}
			} else if m.App != AppSLg || m.Code != CmdPLR {
				c.send(m.Answer(3001).Add(c.originAVPs()...))
				continue
			} else if !matchesDestination(m, c.id) {
				c.send(m.Answer(UnableToDeliver).Add(c.originAVPs()...))
				continue
			}
		}
		switch m.Code {
		case CmdCER:
			c.PeerHost = m.Find(AVPOriginHost, 0).String()
			c.PeerRealm = m.Find(AVPOriginRealm, 0).String()
			a := m.Answer(Success)
			a.Flags = 0
			c.capabilities(a)
			c.send(a)
			c.open.Store(true)
		case CmdDWR:
			a := m.Answer(Success)
			a.Flags = 0
			a.Add(c.originAVPs()...).Add(U32(AVPOriginStateID, 0, c.id.StateID))
			c.send(a)
		case CmdDPR:
			a := m.Answer(Success)
			a.Flags = 0
			a.Add(c.originAVPs()...)
			c.send(a)
			time.Sleep(100 * time.Millisecond)
			return
		default:
			go func(req *Message) {
				var ans *Message
				if c.handler != nil {
					ans = c.handler(c, req)
				}
				if ans == nil {
					ans = req.Answer(UnableToComply)
					ans.Add(c.originAVPs()...)
				}
				c.send(ans)
			}(m)
		}
	}
}

// Origin returns Origin-Host and Origin-Realm AVPs for building messages.
func (id *Identity) Origin() []*AVP {
	return []*AVP{Str(AVPOriginHost, 0, id.OriginHost), Str(AVPOriginRealm, 0, id.OriginRealm)}
}

// PeerConfig configures an outbound peer.
type PeerConfig struct {
	DirectMTReplay bool          `json:"-"` // authenticate inbound MT on this configured direct SGd peer
	Name           string        `json:"name"`
	Address        string        `json:"address"`   // host:port
	Transport      string        `json:"transport"` // tcp (default) or sctp
	Realm          string        `json:"realm"`     // realm served by this peer ("" = default route)
	Host           string        `json:"host"`      // expected Origin-Host; preferred for requests to that Destination-Host
	Apps           []uint32      `json:"-"`         // applications this peer serves; empty: S6a and S13
	Watchdog       time.Duration `json:"-"`
	Source         net.IP        `json:"-"` // local address the connection is bound to; nil: the kernel chooses
}

// PeerStatus is a snapshot for monitoring.
type PeerStatus struct {
	PeerRealm string    `json:"peer_realm,omitempty"`
	PeerApps  []uint32  `json:"peer_applications,omitempty"`
	Name      string    `json:"name"`
	Address   string    `json:"address"`
	Realm     string    `json:"realm"`
	State     string    `json:"state"`
	PeerHost  string    `json:"peer_host"`
	Since     time.Time `json:"since"`
	LastError string    `json:"last_error,omitempty"`
	Requests  uint64    `json:"requests"`
	Failures  uint64    `json:"failures"`
}

// Peer maintains an outbound connection with CER/DWR and reconnection.
type Peer struct {
	cfg     PeerConfig
	id      *Identity
	handler Handler
	log     *slog.Logger

	mu      sync.RWMutex
	conn    *Conn
	state   string
	since   time.Time
	lastErr string

	requests atomic.Uint64
	failures atomic.Uint64
}

// NewPeer creates an outbound peer; call Run to start it.
func NewPeer(cfg PeerConfig, id *Identity, h Handler, log *slog.Logger) *Peer {
	if cfg.Watchdog == 0 {
		cfg.Watchdog = 30 * time.Second
	}
	if cfg.Transport == "" {
		cfg.Transport = "tcp"
	}
	return &Peer{cfg: cfg, id: id, handler: h, log: log, state: "down", since: time.Now()}
}

// Config returns the peer configuration.
func (p *Peer) Config() PeerConfig { return p.cfg }

// Current returns the open connection or nil.
func (p *Peer) Current() *Conn {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.conn
}

// Status returns a monitoring snapshot.
func (p *Peer) Status() PeerStatus {
	p.mu.RLock()
	defer p.mu.RUnlock()
	s := PeerStatus{Name: p.cfg.Name, Address: p.cfg.Address, Realm: p.cfg.Realm, State: p.state, Since: p.since,
		LastError: p.lastErr, Requests: p.requests.Load(), Failures: p.failures.Load()}
	if p.conn != nil {
		s.PeerHost, s.PeerRealm = p.conn.PeerHost, p.conn.PeerRealm
		s.PeerApps = append([]uint32(nil), p.conn.PeerApps...)
		if p.conn.passiveSLg {
			s.PeerApps = []uint32{AppSLg}
		} // the inbound CER admission requires this application
	}
	return s
}

func (p *Peer) setState(state string, c *Conn, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state != state {
		p.since = time.Now()
	}
	p.state, p.conn = state, c
	if err != nil {
		p.lastErr = err.Error()
	}
}

func (p *Peer) dial(ctx context.Context) (transport, error) {
	if p.cfg.Transport == "sctp" {
		host, port, err := net.SplitHostPort(p.cfg.Address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("resolve %s: %v", host, err)
		}
		pn, _ := strconv.Atoi(port)
		var local []net.IP
		if p.cfg.Source != nil {
			local = []net.IP{p.cfg.Source}
		}
		c, err := sctp.Dial(local, ips[0], pn, sctp.Config{OutStreams: 2, InStreams: 2}, 5*time.Second)
		if err != nil {
			return nil, err
		}
		return &sctpTransport{c: c, buf: make([]byte, 1<<16)}, nil
	}
	d := net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	if p.cfg.Source != nil {
		d.LocalAddr = &net.TCPAddr{IP: p.cfg.Source}
	}
	c, err := d.DialContext(ctx, "tcp", p.cfg.Address)
	if err != nil {
		return nil, err
	}
	return &tcpTransport{c: c, r: bufio.NewReaderSize(c, 64<<10)}, nil
}

// Run maintains the connection until ctx is cancelled.
func (p *Peer) Run(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		err := p.session(ctx)
		if ctx.Err() != nil {
			break
		}
		p.setState("down", nil, err)
		p.log.Warn("diameter peer down", "peer", p.cfg.Name, "addr", p.cfg.Address, "err", err, "retry_in", backoff)
		select {
		case <-ctx.Done():
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
	p.setState("down", nil, nil)
}

func (p *Peer) session(ctx context.Context) error {
	p.setState("connecting", nil, nil)
	t, err := p.dial(ctx)
	if err != nil {
		return err
	}
	c := newConn(t, p.id, p.handler, p.log)
	if p.cfg.DirectMTReplay && p.serves(AppSGd) {
		c.directSMSCCEAReady = make(chan struct{})
	}
	go c.serve()
	cer := NewRequest(CmdCER, AppCommon, false)
	c.capabilities(cer)
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	cea, err := c.Request(cctx, cer)
	cancel()
	if err != nil {
		c.Close()
		return fmt.Errorf("CER: %w", err)
	}
	if err := cea.Result(); err != nil {
		c.Close()
		return fmt.Errorf("CEA: %w", err)
	}
	c.PeerHost = cea.Find(AVPOriginHost, 0).String()
	c.PeerRealm = cea.Find(AVPOriginRealm, 0).String()
	// Accept top-level auth applications and 3GPP vendor-specific groups.
	for _, a := range cea.FindAll(AVPAuthApplicationID, 0) {
		if len(a.Data) == 4 {
			c.PeerApps = append(c.PeerApps, a.Uint32())
		}
	}
	for _, group := range cea.FindAll(AVPVendorSpecificAppID, 0) {
		fields := group.Children()
		if Find(fields, AVPVendorID, 0).Uint32() != Vendor3GPP {
			continue
		}
		for _, a := range FindAll(fields, AVPAuthApplicationID, 0) {
			if len(a.Data) == 4 {
				c.PeerApps = append(c.PeerApps, a.Uint32())
			}
		}
	}
	if c.directSMSCCEAReady != nil {
		c.admitDirectSMSC(p, cer, cea)
		close(c.directSMSCCEAReady)
	}
	c.open.Store(true)
	p.setState("open", c, nil)
	p.log.Info("diameter peer open", "peer", p.cfg.Name, "host", c.PeerHost, "realm", c.PeerRealm, "addr", p.cfg.Address)

	tick := time.NewTicker(p.cfg.Watchdog / 3)
	defer tick.Stop()
	var outstanding atomic.Bool
	for {
		select {
		case <-ctx.Done():
			dpr := NewRequest(CmdDPR, AppCommon, false).Add(p.id.Origin()...).Add(U32(AVPDisconnectCause, 0, 0))
			dctx, cancel := context.WithTimeout(context.Background(), time.Second)
			_, _ = c.Request(dctx, dpr)
			cancel()
			c.Close()
			return ctx.Err()
		case <-c.Done():
			return ErrClosed
		case <-tick.C:
			idle := time.Since(time.Unix(0, c.lastRx.Load()))
			if idle < p.cfg.Watchdog || outstanding.Load() {
				continue
			}
			outstanding.Store(true)
			go func() {
				dwr := NewRequest(CmdDWR, AppCommon, false).Add(p.id.Origin()...).Add(U32(AVPOriginStateID, 0, p.id.StateID))
				wctx, cancel := context.WithTimeout(context.Background(), p.cfg.Watchdog)
				_, err := c.Request(wctx, dwr)
				cancel()
				if err != nil {
					p.log.Warn("diameter watchdog failed", "peer", p.cfg.Name, "err", err)
					c.Close()
				}
				outstanding.Store(false)
			}()
		}
	}
}

// Router selects peers by Destination-Realm with failover.
type Router struct {
	mu    sync.RWMutex
	peers []*Peer
	log   *slog.Logger
}

// NewRouter creates a router over peers.
func NewRouter(log *slog.Logger, peers ...*Peer) *Router { return &Router{peers: peers, log: log} }

// Peers returns the configured peers.
func (r *Router) Peers() []*Peer {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]*Peer(nil), r.peers...)
}

// Add registers a peer.
func (r *Router) Add(p *Peer) {
	r.mu.Lock()
	r.peers = append(r.peers, p)
	r.mu.Unlock()
}

// serves reports whether a peer handles an application: peers without an
// explicit list serve the HSS-side applications (S6a, S13) only.
func (p *Peer) serves(app uint32) bool {
	if len(p.cfg.Apps) == 0 {
		return app == AppS6a || app == AppS13 || app == AppCommon
	}
	for _, a := range p.cfg.Apps {
		if a == app {
			return true
		}
	}
	return false
}

// candidates orders the peers for a request: the peer named by
// Destination-Host first, then peers for the realm, then default peers;
// only peers serving the application are considered.
func (r *Router) candidates(realm, host string, app uint32) []*Peer {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var named, exact, dflt []*Peer
	for _, p := range r.peers {
		if !p.serves(app) {
			continue
		}
		pr := p.cfg.Realm
		switch {
		case host != "" && (strings.EqualFold(p.cfg.Host, host) || strings.EqualFold(p.peerHost(), host)):
			named = append(named, p)
		case pr != "" && strings.EqualFold(pr, realm):
			exact = append(exact, p)
		case pr == "" || pr == "*":
			dflt = append(dflt, p)
		}
	}
	return append(append(named, exact...), dflt...)
}

func (p *Peer) peerHost() string {
	if c := p.Current(); c != nil {
		return c.PeerHost
	}
	return ""
}

// Send routes a request to an open peer for its Destination-Realm, failing
// over to the next candidate on transport errors.
func (r *Router) Send(ctx context.Context, m *Message) (*Message, error) {
	realm := m.Find(AVPDestinationRealm, 0).String()
	host := m.Find(AVPDestinationHost, 0).String()
	var lastErr error = ErrNoPeer
	for i, p := range r.candidates(realm, host, m.App) {
		c := p.Current()
		if c == nil {
			continue
		}
		if i > 0 {
			m.Flags |= FlagRetransmit
		}
		p.requests.Add(1)
		request := m
		if c.passiveSLg && m.App == AppSLg && m.Code == CmdLRR {
			copy := *m
			copy.AVPs = append([]*AVP(nil), m.AVPs...)
			for i, a := range copy.AVPs {
				if a.Code == AVPLocationEstimate && a.Vendor == Vendor3GPP {
					copy.AVPs[i] = gmlcEstimate(a.Data)
				}
			}
			request = &copy
		}
		a, err := c.Request(ctx, request)
		if err == nil {
			return a, nil
		}
		p.failures.Add(1)
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

// Serve accepts inbound Diameter connections (used by the lab HSS).
func Serve(ctx context.Context, ln net.Listener, id *Identity, h Handler, log *slog.Logger) {
	ServeConns(ctx, ln, id, h, log, nil)
}

// ServeConns is Serve reporting each accepted connection, so the server
// can also send requests over it (SMS centre, SCEF and GMLC simulators).
func ServeConns(ctx context.Context, ln net.Listener, id *Identity, h Handler, log *slog.Logger, onConn func(*Conn)) {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		c := newConn(&tcpTransport{c: nc, r: bufio.NewReaderSize(nc, 64<<10)}, id, h, log)
		if onConn != nil {
			onConn(c)
		}
		go c.serve()
	}
}

// Probe connects to a peer, exchanges CER/CEA and disconnects cleanly,
// returning the CEA (pre-flight checks against a live HSS or DRA).
func Probe(ctx context.Context, cfg PeerConfig, id *Identity, log *slog.Logger) (*Message, error) {
	p := NewPeer(cfg, id, nil, log)
	t, err := p.dial(ctx)
	if err != nil {
		return nil, err
	}
	c := newConn(t, id, nil, log)
	go c.serve()
	defer c.Close()
	cer := NewRequest(CmdCER, AppCommon, false)
	c.capabilities(cer)
	cea, err := c.Request(ctx, cer)
	if err != nil {
		return nil, fmt.Errorf("CER: %w", err)
	}
	if err := cea.Result(); err != nil {
		return cea, fmt.Errorf("CEA: %w", err)
	}
	dpr := NewRequest(CmdDPR, AppCommon, false).Add(id.Origin()...).Add(U32(AVPDisconnectCause, 0, 0))
	dctx, cancel := context.WithTimeout(context.Background(), time.Second)
	_, _ = c.Request(dctx, dpr)
	cancel()
	return cea, nil
}
