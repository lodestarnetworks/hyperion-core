package diameter

import (
	"bufio"
	"context"
	"log/slog"
	"net"
	"strings"
	"time"
)

// NewInboundSLgPeer represents the single GMLC on an MME's private SLg
// listener. The router may send location reports on its admitted connection.
func NewInboundSLgPeer(host, realm string, source net.IP, id *Identity, h Handler, log *slog.Logger) *Peer {
	local := *id
	local.Apps = []uint32{AppSLg}
	// Bound concurrent positioning transactions across disconnect/reconnect,
	// matching the capacity of the production SLg application.
	slots := make(chan struct{}, 128)
	handle := func(c *Conn, m *Message) *Message {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
			return h(c, m)
		default:
			return m.Answer(TooBusy).Add(local.Origin()...)
		}
	}
	return NewPeer(PeerConfig{Name: host, Host: host, Realm: realm, Address: source.String(), Apps: []uint32{AppSLg}}, &local, handle, log)
}

func matchesAVP(m *Message, code uint32, value string) bool {
	v := m.FindAll(code, 0)
	return len(v) == 1 && strings.EqualFold(v[0].String(), value)
}

func matchesIdentity(m *Message, host, realm string) bool {
	return matchesAVP(m, AVPOriginHost, host) && matchesAVP(m, AVPOriginRealm, realm)
}

func matchesDestination(m *Message, id *Identity) bool {
	return matchesAVP(m, AVPDestinationHost, id.OriginHost) && matchesAVP(m, AVPDestinationRealm, id.OriginRealm)
}

func offersSLg(m *Message) bool {
	for _, group := range m.FindAll(AVPVendorSpecificAppID, 0) {
		avps := group.Children()
		if Find(avps, AVPVendorID, 0).Uint32() == Vendor3GPP && Find(avps, AVPAuthApplicationID, 0).Uint32() == AppSLg {
			return true
		}
	}
	for _, app := range m.FindAll(AVPAuthApplicationID, 0) {
		if app.Uint32() == AppSLg {
			return true
		}
	}
	return false
}

// ServeInboundSLg accepts only the configured source. A peer is visible to
// routing only after it presents its configured identity and completes CER/CEA.
func (p *Peer) ServeInboundSLg(ctx context.Context, ln net.Listener) {
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	source := net.ParseIP(p.cfg.Address)
	slots := make(chan struct{}, 2) // one open connection and one reconnect
	for {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		remote, ok := nc.RemoteAddr().(*net.TCPAddr)
		if !ok || !source.IsLoopback() || !source.Equal(remote.IP) {
			nc.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				p.acceptSLg(ctx, nc)
			}()
		default:
			nc.Close()
		}
	}
}

func (p *Peer) acceptSLg(ctx context.Context, nc net.Conn) {
	id := *p.id
	id.HostIPs = []net.IP{nc.LocalAddr().(*net.TCPAddr).IP}
	t := &tcpTransport{c: nc, r: bufio.NewReader(nc)}
	c := newConn(t, &id, p.handler, p.log)
	defer c.Close()
	stop := context.AfterFunc(ctx, c.Close)
	defer stop()
	if err := nc.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return
	}
	data, err := t.Read()
	if err != nil {
		return
	}
	cer, err := Parse(data)
	if err != nil || !cer.IsRequest() || cer.Code != CmdCER || cer.App != AppCommon {
		return
	}
	result := Success
	if !matchesIdentity(cer, p.cfg.Host, p.cfg.Realm) {
		result = 3010 // DIAMETER_UNKNOWN_PEER
	} else if !offersSLg(cer) {
		result = NoCommonApplication
	}
	p.mu.Lock()
	if result == Success && p.conn != nil {
		result = TooBusy
	}
	cea := cer.Answer(result)
	c.capabilities(cea)
	err = t.Write(cea.Marshal())
	if err != nil || result != Success || nc.SetReadDeadline(time.Time{}) != nil {
		p.mu.Unlock()
		return
	}
	c.PeerHost, c.PeerRealm, c.passiveSLg = p.cfg.Host, p.cfg.Realm, true
	c.open.Store(true)
	p.conn, p.state, p.since = c, "open", time.Now()
	p.mu.Unlock()
	p.log.Info("SLg peer open", "host", p.cfg.Host)
	c.serve()
	p.setState("down", nil, nil)
}
