package mme

// Hot standby: two MMEs share the service addresses (S1-MME, S11) and the
// Diameter identity. The active one serves and replicates every registered
// UE context to the standby over an encrypted link (package ha) whenever
// the context changes; the standby keeps the snapshots without serving.
// When the active stops answering on the link and on its S11 service
// address, the standby runs the takeover hook (which claims the service
// addresses), rebuilds the contexts as ECM-IDLE and starts serving with the
// active's GTP restart counter, so SGWs keep every session (TS 23.007) and
// UEs resume with their existing GUTI and NAS security context.

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/ha"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/nas"
)

// HA roles.
const (
	roleStarting = "starting"
	roleActive   = "active"
	roleStandby  = "standby"
)

type secSnap struct {
	KSI     uint8  `json:"ksi"`
	IntAlg  uint8  `json:"eia"`
	EncAlg  uint8  `json:"eea"`
	KASME   []byte `json:"kasme"`
	KNASInt []byte `json:"knas_int"`
	KNASEnc []byte `json:"knas_enc"`
	ULCount uint32 `json:"ul"`
	DLCount uint32 `json:"dl"`
	Active  bool   `json:"active"`
}

type tunSnap struct {
	SGW    string `json:"sgw"`
	Name   string `json:"name"`
	Local  uint32 `json:"local"`
	Remote uint32 `json:"remote"`
}

type pdnSnap struct {
	PDN
	PGWAddr net.IP `json:"pgw_addr,omitempty"`
}

// ueSnap is the replicated part of a UE context: everything needed to
// serve the UE again from ECM-IDLE.
type ueSnap struct {
	IMSI       string                 `json:"imsi"`
	IMEISV     string                 `json:"imeisv,omitempty"`
	Equipment  string                 `json:"equipment,omitempty"`
	MSISDN     string                 `json:"msisdn,omitempty"`
	GUTI       ident.GUTI             `json:"guti"`
	HasGUTI    bool                   `json:"has_guti"`
	TAI        ident.TAI              `json:"tai"`
	ECGI       ident.ECGI             `json:"ecgi"`
	TAIList    []ident.TAI            `json:"tai_list"`
	UENetCap   []byte                 `json:"ue_net_cap,omitempty"`
	MSNetCap   []byte                 `json:"ms_net_cap,omitempty"`
	NRSecCap   []byte                 `json:"nr_sec_cap,omitempty"`
	DRX        []byte                 `json:"drx,omitempty"`
	RadioCap   []byte                 `json:"radio_cap,omitempty"`
	Sec        *secSnap               `json:"sec,omitempty"`
	NH         []byte                 `json:"nh,omitempty"`
	NCC        uint8                  `json:"ncc"`
	KSI        uint8                  `json:"ksi"`
	Sub        *diameter.Subscription `json:"sub,omitempty"`
	S11        *tunSnap               `json:"s11,omitempty"`
	PDNs       []pdnSnap              `json:"pdns,omitempty"`
	T3324      []byte                 `json:"t3324,omitempty"`
	T3412Ext   []byte                 `json:"t3412ext,omitempty"`
	EDRX       []byte                 `json:"edrx,omitempty"`
	CPCIoT     bool                   `json:"cp_ciot,omitempty"`
	UPCIoT     bool                   `json:"up_ciot,omitempty"`
	NoPDN      bool                   `json:"no_pdn,omitempty"`
	SMSReg     bool                   `json:"sms_reg,omitempty"`
	S11U       uint32                 `json:"s11u,omitempty"`
	AttachedAt time.Time              `json:"attached_at"`
}

func (u *UE) snapshot() *ueSnap {
	s := &ueSnap{IMSI: u.IMSI, IMEISV: u.IMEISV, Equipment: u.equipment, MSISDN: u.MSISDN, GUTI: u.guti, HasGUTI: u.hasGUTI,
		TAI: u.tai, ECGI: u.ecgi, TAIList: u.taiList, UENetCap: u.ueNetCap, MSNetCap: u.msNetCap, NRSecCap: u.nrSecCap,
		DRX: u.drx, RadioCap: u.radioCap, NH: u.nh, NCC: u.ncc, KSI: u.ksi, Sub: u.sub, T3324: u.t3324,
		T3412Ext: u.t3412ext, EDRX: u.edrx, CPCIoT: u.cpCIoT, UPCIoT: u.upCIoT, NoPDN: u.noPDN, SMSReg: u.smsReg, S11U: u.s11u, AttachedAt: u.attachedAt}
	if c := u.sec; c != nil {
		s.Sec = &secSnap{KSI: c.KSI, IntAlg: c.IntAlg, EncAlg: c.EncAlg, KASME: c.KASME, KNASInt: c.KNASInt, KNASEnc: c.KNASEnc,
			ULCount: c.ULCount, DLCount: c.DLCount, Active: c.Active}
	}
	if t := u.s11; t != nil && t.sgw != nil {
		s.S11 = &tunSnap{SGW: t.sgw.String(), Name: t.name, Local: t.local, Remote: t.remote}
	}
	for _, p := range u.pdns {
		s.PDNs = append(s.PDNs, pdnSnap{PDN: *p, PGWAddr: p.pgwAddr})
	}
	return s
}

// restoreUE rebuilds a replicated context as ECM-IDLE. It runs before the
// MME starts serving, so no actor is running yet.
func (m *MME) restoreUE(s *ueSnap) (*UE, error) {
	if s.Sec == nil || !s.HasGUTI || s.IMSI == "" {
		return nil, fmt.Errorf("incomplete context for %s", s.IMSI)
	}
	u := m.ues.create(m)
	u.IMSI, u.IMEISV, u.equipment, u.MSISDN = s.IMSI, s.IMEISV, s.Equipment, s.MSISDN
	u.guti, u.hasGUTI, u.tai, u.ecgi, u.taiList = s.GUTI, true, s.TAI, s.ECGI, s.TAIList
	u.ueNetCap, u.msNetCap, u.nrSecCap, u.drx, u.radioCap = s.UENetCap, s.MSNetCap, s.NRSecCap, s.DRX, s.RadioCap
	u.sec = &nas.SecurityContext{KSI: s.Sec.KSI, IntAlg: s.Sec.IntAlg, EncAlg: s.Sec.EncAlg, KASME: s.Sec.KASME,
		KNASInt: s.Sec.KNASInt, KNASEnc: s.Sec.KNASEnc, ULCount: s.Sec.ULCount, DLCount: s.Sec.DLCount, Active: s.Sec.Active}
	u.nh, u.ncc, u.ksi, u.sub = s.NH, s.NCC, s.KSI, s.Sub
	u.t3324, u.t3412ext, u.edrx, u.cpCIoT, u.noPDN, u.smsReg = s.T3324, s.T3412Ext, s.EDRX, s.CPCIoT, s.NoPDN, s.SMSReg
	u.upCIoT = s.UPCIoT
	u.attachedAt, u.lastSeen = s.AttachedAt, time.Now()
	u.op = m.operatorForPLMN(s.GUTI.PLMN)
	if u.op == nil {
		u.op = m.operatorForIMSI(s.IMSI)
	}
	if s.S11 != nil {
		addr, err := net.ResolveUDPAddr("udp", s.S11.SGW)
		if err != nil {
			return nil, err
		}
		u.s11 = &tunnel{sgw: addr, name: s.S11.Name, local: s.S11.Local, remote: s.S11.Remote}
	}
	for i := range s.PDNs {
		p := s.PDNs[i].PDN
		p.pgwAddr = s.PDNs[i].PGWAddr
		if p.Bearers == nil {
			p.Bearers = map[uint8]*Bearer{}
		}
		for _, b := range p.Bearers {
			b.ENBU = nil // the eNodeB side is gone with the old S1 associations
		}
		u.pdns = append(u.pdns, &p)
	}
	u.emm, u.ecm, u.idleSince = emmRegistered, ecmIdle, time.Now()
	m.ues.setIMSI(u, s.IMSI)
	m.ues.setMTMSI(u, 0, s.GUTI.MTMSI, false)
	if u.s11 != nil {
		m.ues.setTEID(u, u.s11.local)
	}
	if s.S11U != 0 {
		u.s11u = s.S11U
		m.ues.setCPTEID(u, s.S11U)
	}
	u.startTimer(tMobileReachable, u.periodicTAU()+4*time.Minute)
	u.publish()
	return u, nil
}

// replicate sends the context to the standby when it changed. It runs in
// the UE's actor after every event.
func (u *UE) replicate(force bool) {
	h := u.m.ha
	if h == nil || u.IMSI == "" || !h.isActive() {
		return
	}
	if u.emm != emmRegistered || u.sec == nil || !u.hasGUTI {
		if u.repHash != 0 {
			u.repHash = 0
			h.send(haMsg{T: "del", IMSI: u.IMSI})
		}
		return
	}
	b, err := json.Marshal(u.snapshot())
	if err != nil {
		return
	}
	f := fnv.New64a()
	f.Write(b)
	sum := f.Sum64() | 1
	if sum == u.repHash && !force {
		return
	}
	u.repHash = sum
	h.send(haMsg{T: "put", IMSI: u.IMSI, UE: b})
}

type evReplicate struct{}

// haMsg is one frame on the replication link.
type haMsg struct {
	T       string          `json:"t"` // hello, hb, sync, put, del
	Role    string          `json:"role,omitempty"`
	Node    string          `json:"node,omitempty"`
	Epoch   uint64          `json:"epoch,omitempty"`
	Restart int             `json:"restart,omitempty"`
	TEID    uint32          `json:"teid,omitempty"`
	IMSI    string          `json:"imsi,omitempty"`
	UE      json.RawMessage `json:"ue,omitempty"`
}

// HANode runs the hot standby role of one MME.
type HANode struct {
	m      *MME
	cfg    config.HA
	secret []byte
	log    *slog.Logger

	// OnActivate starts serving (Diameter peers, then the MME itself).
	OnActivate func() error
	// OnStepDown is called when another active MME wins a split brain;
	// the process should restart and come back as standby.
	OnStepDown func()

	mu          sync.Mutex
	role        string
	epoch       uint64
	link        *ha.Conn
	out         chan haMsg
	snaps       map[string]json.RawMessage
	peerRestart int // -1 unknown
	peerTEID    uint32
	lastSeen    time.Time
	started     time.Time
	lagging     bool // the send queue overflowed: a full sync is needed
	takeovers   int
	restartVal  atomic.Int32 // our GTP restart counter + 1 once serving
}

// NewHANode prepares hot standby for m. It does not start serving.
func NewHANode(m *MME, cfg config.HA, log *slog.Logger) (*HANode, error) {
	secret, err := os.ReadFile(cfg.SecretFile)
	if err != nil {
		return nil, fmt.Errorf("ha secret: %w", err)
	}
	secret = []byte(strings.TrimSpace(string(secret)))
	if len(secret) < 16 {
		return nil, fmt.Errorf("ha secret in %s must be at least 16 characters", cfg.SecretFile)
	}
	h := &HANode{m: m, cfg: cfg, secret: secret, log: log.With("component", "ha"), role: roleStarting,
		snaps: map[string]json.RawMessage{}, peerRestart: -1, started: time.Now(), out: make(chan haMsg, 8192)}
	h.epoch = h.loadEpoch()
	m.ha = h
	m.reg.NewGaugeFunc("hyperion_mme_ha_state", "Hot standby role (1 for the current role) and replicated contexts.", "metric",
		func() map[string]float64 {
			st := h.Status()
			out := map[string]float64{"active": 0, "standby": 0, "contexts": float64(st.Contexts)}
			if st.Role == roleActive {
				out["active"] = 1
			} else if st.Role == roleStandby {
				out["standby"] = 1
			}
			if st.PeerConnected {
				out["peer_connected"] = 1
			} else {
				out["peer_connected"] = 0
			}
			return out
		})
	return h, nil
}

// HAStatus describes the hot standby state.
type HAStatus struct {
	Enabled       bool   `json:"enabled"`
	Role          string `json:"role"`
	Node          string `json:"node"`
	Epoch         uint64 `json:"epoch"`
	PeerConnected bool   `json:"peer_connected"`
	Peer          string `json:"peer"`
	Contexts      int    `json:"contexts"` // standby: snapshots held; active: registered UEs
	Takeovers     int    `json:"takeovers"`
}

// Status reports the current state.
func (h *HANode) Status() HAStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := HAStatus{Enabled: true, Role: h.role, Node: strings.ToLower(h.cfg.Role), Epoch: h.epoch, PeerConnected: h.link != nil,
		Peer: h.cfg.Peer, Contexts: len(h.snaps), Takeovers: h.takeovers}
	if h.role == roleActive {
		st.Contexts = h.m.ues.count()
	}
	return st
}

// HAStatus reports hot standby state (Enabled false when not configured).
func (m *MME) HAStatus() HAStatus {
	if m.ha == nil {
		return HAStatus{}
	}
	return m.ha.Status()
}

func (h *HANode) isActive() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.role == roleActive && h.link != nil
}

func (h *HANode) send(msg haMsg) {
	select {
	case h.out <- msg:
	default:
		h.mu.Lock()
		h.lagging = true
		h.mu.Unlock()
	}
}

func (h *HANode) epochPath() string { return filepath.Join(h.m.cfg.StateDir, "ha-epoch") }

func (h *HANode) loadEpoch() uint64 {
	b, _ := os.ReadFile(h.epochPath())
	v, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return v
}

func (h *HANode) primary() bool { return strings.EqualFold(h.cfg.Role, "primary") }

// Run drives the role until ctx ends.
func (h *HANode) Run(ctx context.Context) {
	links := make(chan *ha.Conn, 1)
	if h.primary() {
		go h.accept(ctx, links)
	} else {
		go h.dial(ctx, links)
	}
	hb := time.Duration(max(h.cfg.HeartbeatMs, 50)) * time.Millisecond
	dead := time.Duration(max(h.cfg.DeadAfterMs, 3*h.cfg.HeartbeatMs)) * time.Millisecond
	tick := time.NewTicker(hb)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case l := <-links:
			h.attach(ctx, l)
		case <-tick.C:
			h.mu.Lock()
			role, linked, last, lag := h.role, h.link != nil, h.lastSeen, h.lagging
			h.mu.Unlock()
			switch {
			case role == roleStarting && !linked && time.Since(h.started) > 2*dead:
				h.activate("no peer answered at start-up")
			case role == roleStandby && time.Since(last) > dead:
				if h.peerAlive() {
					h.log.Warn("replication link silent but the active MME still answers on S11; staying standby")
					h.mu.Lock()
					h.lastSeen = time.Now()
					h.mu.Unlock()
					continue
				}
				h.activate("active MME stopped answering")
			case role == roleActive && linked && lag:
				h.mu.Lock()
				h.lagging = false
				h.mu.Unlock()
				h.fullSync()
			}
			if linked {
				h.send(h.heartbeat())
			}
		}
	}
}

func (h *HANode) heartbeat() haMsg {
	h.mu.Lock()
	defer h.mu.Unlock()
	msg := haMsg{T: "hb", Role: h.role, Epoch: h.epoch}
	if r := h.restartVal.Load(); h.role == roleActive && r > 0 {
		msg.Restart, msg.TEID = int(r), h.m.teids.Load() // the restart counter is sent +1 so 0 survives omitempty
	}
	return msg
}

func (h *HANode) accept(ctx context.Context, links chan<- *ha.Conn) {
	ln, err := net.Listen("tcp", h.cfg.Listen)
	if err != nil {
		h.log.Error("replication listener failed", "addr", h.cfg.Listen, "err", err)
		return
	}
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			l, err := ha.Handshake(c, h.secret, false)
			if err != nil {
				h.log.Warn("replication peer rejected", "from", c.RemoteAddr(), "err", err)
				return
			}
			links <- l
		}()
	}
}

func (h *HANode) dial(ctx context.Context, links chan<- *ha.Conn) {
	for ctx.Err() == nil {
		h.mu.Lock()
		linked := h.link != nil
		h.mu.Unlock()
		if !linked {
			d := net.Dialer{Timeout: time.Second}
			if c, err := d.DialContext(ctx, "tcp", h.cfg.Peer); err == nil {
				if l, err := ha.Handshake(c, h.secret, true); err == nil {
					links <- l
				} else {
					h.log.Warn("replication handshake failed", "peer", h.cfg.Peer, "err", err)
				}
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

// attach adopts a new link, replacing any previous one.
func (h *HANode) attach(ctx context.Context, l *ha.Conn) {
	h.mu.Lock()
	if h.link != nil {
		h.link.Close()
	}
	h.link, h.lastSeen = l, time.Now()
	role, epoch := h.role, h.epoch
	h.mu.Unlock()
	h.log.Info("replication link up", "peer", l.RemoteAddr(), "role", role)
	lctx, cancel := context.WithCancel(ctx)
	go func() {
		defer cancel()
		for {
			select {
			case <-lctx.Done():
				return
			case msg := <-h.out:
				if err := l.Send(msg); err != nil {
					l.Close()
					return
				}
			}
		}
	}()
	_ = l.Send(haMsg{T: "hello", Role: role, Node: strings.ToLower(h.cfg.Role), Epoch: epoch})
	go func() {
		defer cancel()
		for {
			var msg haMsg
			if err := l.Recv(&msg); err != nil {
				h.mu.Lock()
				if h.link == l {
					h.link = nil
				}
				h.mu.Unlock()
				l.Close()
				h.log.Warn("replication link down", "err", err)
				return
			}
			h.receive(msg)
		}
	}()
}

func (h *HANode) receive(msg haMsg) {
	h.mu.Lock()
	h.lastSeen = time.Now()
	role := h.role
	h.mu.Unlock()
	switch msg.T {
	case "hello", "hb":
		if msg.Restart > 0 {
			h.mu.Lock()
			h.peerRestart, h.peerTEID = msg.Restart-1, msg.TEID
			h.mu.Unlock()
		}
		if msg.T == "hello" || msg.Role != role {
			h.negotiate(msg)
		}
	case "sync":
		h.mu.Lock()
		if h.role != roleActive {
			h.snaps = map[string]json.RawMessage{}
		}
		h.mu.Unlock()
	case "put":
		h.mu.Lock()
		if h.role != roleActive {
			h.snaps[msg.IMSI] = msg.UE
		}
		h.mu.Unlock()
	case "del":
		h.mu.Lock()
		delete(h.snaps, msg.IMSI)
		h.mu.Unlock()
	}
}

// negotiate settles the roles from the peer's announcement.
func (h *HANode) negotiate(peer haMsg) {
	h.mu.Lock()
	me := h.role
	h.mu.Unlock()
	switch {
	case peer.Role == roleActive && me == roleActive:
		// Split brain (both served while the link was down): the higher
		// epoch, then the primary, keeps the role.
		if peer.Epoch > h.epoch || (peer.Epoch == h.epoch && !h.primary()) {
			h.log.Error("another active MME with priority over this one: stepping down")
			if h.OnStepDown != nil {
				h.OnStepDown()
			}
		}
	case peer.Role == roleActive:
		h.setRole(roleStandby)
	case me == roleActive:
		h.fullSync()
	case me == roleStandby && peer.Role == roleStarting:
		h.activate("the active MME restarted and lost its contexts")
	case me == roleStarting && peer.Role == roleStarting && h.primary():
		h.activate("both MMEs starting: primary takes the active role")
	case me == roleStarting && peer.Role == roleStarting:
		// The primary will announce itself active.
	}
}

func (h *HANode) setRole(r string) {
	h.mu.Lock()
	changed := h.role != r
	h.role = r
	h.mu.Unlock()
	if changed {
		h.log.Info("hot standby role", "role", r)
	}
}

// fullSync sends every registered context to the standby.
func (h *HANode) fullSync() {
	h.send(haMsg{T: "sync"})
	for _, u := range h.m.ues.all() {
		u.post(&evReplicate{})
	}
	h.send(h.heartbeat())
}

// peerAlive asks the service S11 address with a GTPv2 echo: if it answers,
// the active MME still serves and only the link is broken.
func (h *HANode) peerAlive() bool {
	m := h.m
	g, err := gtpv2.Listen(net.JoinHostPort(m.res.S11IP.String(), "0"), 1, nil, slog.New(slog.DiscardHandler))
	if err != nil {
		// The service address is not on this host (it is still on the
		// active one); fall back to any local address.
		if g, err = gtpv2.Listen(":0", 1, nil, slog.New(slog.DiscardHandler)); err != nil {
			return false
		}
	}
	g.T3, g.N3 = 500*time.Millisecond, 2
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go g.Serve(ctx)
	defer g.Close()
	peer := &net.UDPAddr{IP: m.res.S11IP, Port: m.cfg.Network.S11Port}
	_, err = g.Request(ctx, peer, gtpv2.New(gtpv2.EchoRequest, 0, false, gtpv2.Recovery(1)))
	return err == nil
}

// activate takes the active role: claims the service addresses, restores
// the replicated contexts and starts serving.
func (h *HANode) activate(reason string) {
	h.mu.Lock()
	if h.role == roleActive {
		h.mu.Unlock()
		return
	}
	h.role = roleActive
	h.epoch++
	h.takeovers++
	snaps, restart, teid := h.snaps, h.peerRestart, h.peerTEID
	h.snaps = map[string]json.RawMessage{}
	epoch := h.epoch
	h.mu.Unlock()
	h.log.Warn("taking the active role", "reason", reason, "epoch", epoch, "contexts", len(snaps))
	_ = os.MkdirAll(h.m.cfg.StateDir, 0o750)
	_ = os.WriteFile(h.epochPath(), []byte(strconv.FormatUint(epoch, 10)), 0o640)
	if h.cfg.TakeoverHook != "" {
		h.runHook(h.cfg.TakeoverHook, "takeover")
	}
	restored := 0
	var maxTEID uint32
	for imsi, raw := range snaps {
		var s ueSnap
		if err := json.Unmarshal(raw, &s); err != nil {
			h.log.Warn("unusable replicated context", "imsi", imsi, "err", err)
			continue
		}
		u, err := h.m.restoreUE(&s)
		if err != nil {
			h.log.Warn("context not restored", "imsi", imsi, "err", err)
			continue
		}
		restored++
		if u.s11 != nil && u.s11.local > maxTEID {
			maxTEID = u.s11.local
		}
	}
	if teid < maxTEID {
		teid = maxTEID
	}
	if teid > 0 {
		h.m.teids.Store(teid + 4096)
	}
	if restart >= 0 {
		r := uint8(restart)
		h.m.restartPreset = &r
	}
	h.m.event("", "ha-takeover", "success", fmt.Sprintf("%s; %d contexts restored", reason, restored))
	if h.OnActivate != nil {
		if err := h.OnActivate(); err != nil {
			h.log.Error("could not start serving after takeover", "err", err)
			if h.OnStepDown != nil {
				h.OnStepDown()
			}
			return
		}
	}
	h.send(haMsg{T: "hello", Role: roleActive, Node: strings.ToLower(h.cfg.Role), Epoch: epoch})
	h.fullSync()
}

func (h *HANode) runHook(cmdline, what string) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/sh", "-c", cmdline).CombinedOutput()
	if err != nil {
		h.log.Error("hot standby hook failed", "hook", what, "err", err, "output", strings.TrimSpace(string(out)))
		return
	}
	h.log.Info("hot standby hook done", "hook", what)
}
