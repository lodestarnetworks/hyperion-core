// Package mme is the Hyperion Mobility Management Entity: S1-MME towards
// eNodeBs, NAS EMM/ESM towards UEs, S6a towards HSSs and S11 towards
// SGW-Cs, with multi-operator (federation) support, gateway failover and
// observability hooks for the management UI.
package mme

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/gtpu"
	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/metrics"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
	"lodestarnetworks.co.uk/mme/internal/sctp"
)

// S6a is the subset of the S6a client used by the MME.
type S6a interface {
	AuthenticationInformation(ctx context.Context, imsi string, visited ident.PLMN, n int, resync []byte, d diameter.Destination) ([]diameter.EUTRANVector, error)
	UpdateLocation(ctx context.Context, imsi string, visited ident.PLMN, flags uint32, imeisv string, d diameter.Destination) (*diameter.Subscription, error)
	Purge(ctx context.Context, imsi string, d diameter.Destination) error
}

type operator struct {
	cfg        config.Operator
	plmn       ident.PLMN
	equivalent []ident.PLMN
	dns        []net.IP
	pcscf      []net.IP
}

func (o *operator) name() string {
	if o == nil {
		return ""
	}
	return o.cfg.Name
}

// Event is a notable procedure outcome shown in the UI.
type Event struct {
	Time   time.Time `json:"time"`
	IMSI   string    `json:"imsi,omitempty"`
	Kind   string    `json:"kind"`
	Result string    `json:"result"`
	Detail string    `json:"detail,omitempty"`
}

// MME is the running entity.
type MME struct {
	cfg *config.Config
	res *config.Resolved
	log *slog.Logger
	// pwsEvidence writes per-eNodeB warning responses as JSON lines for the
	// cell broadcast control room (pws.evidence_log); nil when not configured.
	pwsEvidence     *slog.Logger
	pwsEvidenceFile *os.File
	reg             *metrics.Registry
	met             *mmeMetrics
	ctx             context.Context
	stop            context.CancelFunc

	ops     []*operator
	gummeis []ident.GUMMEI

	s1ln  *sctp.Listener
	enbMu sync.RWMutex
	enbs  map[*ENB]struct{}

	s11     *gtpv2.Conn
	s6a     S6a
	s13     S13
	restart uint8

	ues     *store
	mmeIDs  atomic.Uint32
	teids   atomic.Uint32
	rr      atomic.Uint64
	started time.Time

	overloaded atomic.Bool
	draining   atomic.Bool

	evMu   sync.Mutex
	events []Event
	fails  failures // grouped failed procedures, guarded by evMu

	monMu    sync.Mutex
	monitors map[string]context.CancelFunc

	peers []*poolPeer // S10 MMEs and N26 AMFs

	vlrs    []*vlrPeer // SGs MSC/VLRs
	mmeName string     // SGs MME name

	warn warningSet // active public warnings

	gtpu *gtpu.Conn // S11-U for control plane CIoT data

	directMT directMTCache  // direct SMSC transactions shared across reconnects
	smsc     SMSC           // SGd towards the SMS centre (SMS in MME)
	scef     SCEF           // T6a towards SCEFs (non-IP data delivery)
	gmlc     GMLC           // SLg Location-Report towards the GMLC
	sls      *slsLink       // SLs association to the E-SMLC
	cells    []cellLocation // configured cell locations for cell-ID positioning

	ha            *HANode // hot standby (nil when not configured)
	restartPreset *uint8  // GTP restart counter inherited at a hot standby takeover

	limiter   rateLimiter   // attach rate limit
	throttled atomic.Uint64 // attaches rejected by the limiter since the last check
}

type mmeMetrics struct {
	s1     *metrics.CounterVec
	nas    *metrics.CounterVec
	procs  *metrics.CounterVec
	causes *metrics.CounterVec
	s6aLat *metrics.Histogram
	s11Lat *metrics.Histogram
	s11    *metrics.CounterVec
	nrData *metrics.CounterVec
	sgs    *metrics.CounterVec
	cpData *metrics.CounterVec

	foreignS1 *metrics.Counter
}

// New builds the MME. s6a may be nil and set later with SetS6a.
func New(cfg *config.Config, res *config.Resolved, reg *metrics.Registry, log *slog.Logger) (*MME, error) {
	m := &MME{cfg: cfg, res: res, log: log, reg: reg, enbs: map[*ENB]struct{}{}, ues: newStore(),
		started: time.Now(), monitors: map[string]context.CancelFunc{}}
	m.mmeIDs.Store(rand.Uint32() & 0xffff)
	m.teids.Store(rand.Uint32()&0x00ffffff | 1)
	for _, oc := range cfg.Operators {
		o := &operator{cfg: oc, plmn: oc.PLMN()}
		for _, e := range oc.EquivalentPLMNs {
			if p, err := ident.ParsePLMN(e); err == nil {
				o.equivalent = append(o.equivalent, p)
			}
		}
		for _, d := range oc.DNS {
			if ip := net.ParseIP(d); ip != nil {
				o.dns = append(o.dns, ip)
			}
		}
		for _, d := range oc.PCSCF {
			if ip := net.ParseIP(d); ip != nil {
				o.pcscf = append(o.pcscf, ip)
			}
		}
		m.ops = append(m.ops, o)
		m.gummeis = append(m.gummeis, ident.GUMMEI{PLMN: o.plmn, MMEGI: cfg.MME.GroupID, MMEC: cfg.MME.Code})
	}
	if len(m.ops) == 0 {
		return nil, errors.New("mme: no operators configured")
	}
	m.peers = append(newPoolPeers(cfg.Pool.Peers), sgsnPeers(cfg.S3)...)
	m.warn.active = map[uint32]*Warning{}
	m.met = &mmeMetrics{
		s1:     reg.NewCounterVec("hyperion_mme_s1ap_messages_total", "S1AP messages by direction and procedure.", "direction", "procedure"),
		nas:    reg.NewCounterVec("hyperion_mme_nas_messages_total", "NAS messages by direction and type.", "direction", "message"),
		procs:  reg.NewCounterVec("hyperion_mme_procedures_total", "MME procedures by name and result.", "procedure", "result"),
		causes: reg.NewCounterVec("hyperion_mme_rejects_total", "Rejections by procedure and cause.", "procedure", "cause"),
		s6aLat: reg.NewHistogram("hyperion_mme_s6a_latency_seconds", "S6a request latency.", metrics.LatencyBuckets, "command"),
		s11Lat: reg.NewHistogram("hyperion_mme_s11_latency_seconds", "S11 request latency.", metrics.LatencyBuckets, "message"),
		s11:    reg.NewCounterVec("hyperion_mme_s11_messages_total", "S11 messages by direction and type.", "direction", "message"),
		nrData: reg.NewCounterVec("hyperion_mme_secondary_rat_bytes_total", "Data volume reported for EN-DC secondary RATs.", "rat", "direction"),
		sgs:    reg.NewCounterVec("hyperion_mme_sgsap_messages_total", "SGsAP messages by direction and type.", "direction", "message"),
		cpData: reg.NewCounterVec("hyperion_mme_cp_data_bytes_total", "User data carried over NAS (control plane CIoT).", "direction"),

		foreignS1: reg.NewCounter("hyperion_mme_s1ap_foreign_ue_messages_total",
			"UE-associated S1AP messages dropped because the UE is served by a different eNodeB."),
	}
	reg.NewGaugeFunc("hyperion_mme_enbs_connected", "Connected eNodeBs with completed S1 setup.", "", func() map[string]float64 {
		return map[string]float64{"": float64(len(m.ENBs()))}
	})
	reg.NewGaugeFunc("hyperion_mme_ues", "UE contexts by EMM/ECM state.", "state", func() map[string]float64 {
		s := m.Stats()
		return map[string]float64{"registered": float64(s.Registered), "connected": float64(s.Connected),
			"idle": float64(s.Idle), "deregistered": float64(s.Deregistered)}
	})
	reg.NewGaugeFunc("hyperion_mme_pdn_sessions", "Active PDN connections.", "", func() map[string]float64 {
		return map[string]float64{"": float64(m.Stats().PDNs)}
	})
	reg.NewGaugeFunc("hyperion_mme_bearers", "Active EPS bearers.", "", func() map[string]float64 {
		return map[string]float64{"": float64(m.Stats().Bearers)}
	})
	reg.NewGaugeFunc("hyperion_mme_gateway_up", "GTP-C path state per gateway (1 = up).", "gateway", func() map[string]float64 {
		out := map[string]float64{}
		for _, g := range m.GatewayStatus() {
			v := 0.0
			if g.Up {
				v = 1
			}
			out[g.Name] = v
		}
		return out
	})
	return m, nil
}

// SetS6a installs the S6a client.
func (m *MME) SetS6a(s S6a) { m.s6a = s }

// Config returns the active configuration.
func (m *MME) Config() *config.Config { return m.cfg }

// Resolved returns the resolved runtime addresses.
func (m *MME) Resolved() *config.Resolved { return m.res }

func (m *MME) loadRestartCounter() uint8 {
	p := filepath.Join(m.cfg.StateDir, "gtp-restart-counter")
	var v uint64
	if b, err := os.ReadFile(p); err == nil {
		v, _ = strconv.ParseUint(strings.TrimSpace(string(b)), 10, 8)
	}
	v = (v + 1) % 256
	_ = os.MkdirAll(m.cfg.StateDir, 0o750)
	if err := os.WriteFile(p, []byte(strconv.FormatUint(v, 10)), 0o640); err != nil {
		m.log.Warn("cannot persist GTP restart counter", "path", p, "err", err)
	}
	return uint8(v)
}

// Start opens S1-MME and S11 and begins serving.
func (m *MME) Start(ctx context.Context) error {
	m.ctx, m.stop = context.WithCancel(ctx)
	if p := m.cfg.PWS.EvidenceLog; p != "" && m.pwsEvidence == nil {
		// Appended only, so a reader can record the size before a broadcast
		// and read just that broadcast's responses afterwards.
		if f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640); err != nil {
			m.log.Error("cannot open the PWS evidence log; warning deliveries will not be recorded", "path", p, "err", err)
		} else {
			m.pwsEvidenceFile = f
			m.pwsEvidence = slog.New(slog.NewJSONHandler(f, nil))
		}
	}
	if m.restartPreset != nil {
		// Taking over from a hot standby peer: keep its restart counter so
		// the SGWs keep the sessions (TS 23.007 clause 7).
		m.restart = *m.restartPreset
		_ = os.MkdirAll(m.cfg.StateDir, 0o750)
		_ = os.WriteFile(filepath.Join(m.cfg.StateDir, "gtp-restart-counter"), []byte(strconv.Itoa(int(m.restart))), 0o640)
	} else if path := m.cfg.Gateways.RecoveryCounterFile; path != "" {
		counter, err := advanceServingRecoveryCounter(path)
		if err != nil {
			return err
		}
		m.restart = counter
	} else {
		m.restart = m.loadRestartCounter()
	}
	if m.ha != nil {
		m.ha.restartVal.Store(int32(m.restart) + 1)
	}
	s11addr := net.JoinHostPort(m.res.S11IP.String(), strconv.Itoa(m.cfg.Network.S11Port))
	c, err := gtpv2.Listen(s11addr, m.restart, m.onS11Request, m.log)
	if err != nil {
		return fmt.Errorf("S11 listen %s: %w", s11addr, err)
	}
	if m.cfg.Gateways.T3Ms > 0 {
		c.T3 = time.Duration(m.cfg.Gateways.T3Ms) * time.Millisecond
	}
	if m.cfg.Gateways.N3 > 0 {
		c.N3 = m.cfg.Gateways.N3
	}
	c.OnPath = m.onGatewayPath
	m.s11 = c
	go c.Serve(m.ctx)
	for _, g := range m.cfg.Gateways.SGW {
		m.monitorGateway(g)
	}
	for _, p := range m.peers {
		m.monitorPeer(p)
	}
	m.startSGs()
	if err := m.startGTPU(); err != nil {
		m.log.Error("control plane CIoT data not available", "err", err)
	}
	if err := m.startSBc(); err != nil {
		m.log.Error("SBc-AP not available", "err", err)
	}
	m.startLCS()

	ln, err := sctp.Listen(m.res.S1IPs, m.cfg.Network.S1Port, sctp.Config{
		OutStreams: m.cfg.Network.SCTPStreams, InStreams: m.cfg.Network.SCTPStreams,
		RTOInitialMs: m.cfg.Network.SCTPRTOInitMs, RTOMinMs: m.cfg.Network.SCTPRTOMinMs, RTOMaxMs: m.cfg.Network.SCTPRTOMaxMs})
	if err != nil {
		c.Close()
		return fmt.Errorf("S1-MME listen %v:%d: %w", m.res.S1IPs, m.cfg.Network.S1Port, err)
	}
	m.s1ln = ln
	go m.acceptLoop()
	go m.housekeeping()
	m.log.Info("MME started", "name", m.cfg.MME.Name, "s1_mme", fmt.Sprintf("%v:%d", m.res.S1IPs, m.cfg.Network.S1Port),
		"s11", s11addr, "plmns", m.res.PLMNs, "mmegi", m.cfg.MME.GroupID, "mmec", m.cfg.MME.Code, "gtp_restart_counter", m.restart)
	return nil
}

// Ready reports whether the MME can serve signalling.
func (m *MME) Ready() (bool, string) {
	if m.s1ln == nil || m.s11 == nil {
		return false, "listeners not started"
	}
	if m.draining.Load() {
		return false, "draining"
	}
	if m.s6a == nil {
		return false, "no S6a client"
	}
	return true, "ok"
}

// Drain advertises zero relative capacity so eNodeBs steer new UEs to other
// MMEs in the pool, then waits.
func (m *MME) Drain(d time.Duration) {
	if m.draining.Swap(true) {
		return
	}
	m.log.Info("draining: advertising relative MME capacity 0", "wait", d)
	for _, e := range m.ENBs() {
		e.send(s1ap.MMEConfigurationUpdate(m.cfg.MME.Name, m.servedGUMMEIs(), 0), false, 0)
	}
	time.Sleep(d)
}

// Stop closes the listeners and associations.
func (m *MME) Stop() {
	if m.stop != nil {
		m.stop()
	}
	if m.pwsEvidenceFile != nil {
		defer m.pwsEvidenceFile.Close()
	}
	if m.s1ln != nil {
		m.s1ln.Close()
	}
	for _, e := range m.ENBs() {
		e.close()
	}
	if m.s11 != nil {
		m.s11.Close()
	}
}

func (m *MME) acceptLoop() {
	for {
		c, err := m.s1ln.Accept()
		if err != nil {
			if m.ctx.Err() != nil {
				return
			}
			m.log.Warn("S1 accept failed", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go m.serveENB(c)
	}
}

func (m *MME) housekeeping() {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-t.C:
			m.checkOverload()
		}
	}
}

func (m *MME) checkOverload() {
	n := m.ues.count()
	hi, lo := m.cfg.MME.MaxUEs*95/100, m.cfg.MME.MaxUEs*85/100
	full := m.cfg.MME.MaxUEs > 0 && n >= hi
	calm := m.cfg.MME.MaxUEs <= 0 || n <= lo
	if m.rateOverloaded() {
		full, calm = true, false
	}
	switch {
	case full && !m.overloaded.Load():
		m.overloaded.Store(true)
		m.log.Warn("overload start", "ues", n, "max", m.cfg.MME.MaxUEs)
		for _, e := range m.ENBs() {
			e.send(s1ap.OverloadStart(s1ap.OverloadRejectNonEmergencyMODT, m.gummeis), false, 0)
		}
	case calm && m.overloaded.Load():
		m.overloaded.Store(false)
		m.log.Info("overload stop", "ues", n)
		for _, e := range m.ENBs() {
			e.send(s1ap.OverloadStop(m.gummeis), false, 0)
		}
	}
}

func (m *MME) event(imsi, kind, result, detail string) {
	m.met.procs.With(kind, result).Inc()
	m.evMu.Lock()
	now := time.Now()
	m.events = append(m.events, Event{Time: now, IMSI: imsi, Kind: kind, Result: result, Detail: detail})
	m.recordFailure(now, imsi, kind, result, detail)
	if len(m.events) > 500 {
		m.events = m.events[len(m.events)-500:]
	}
	m.evMu.Unlock()
}

// Events returns recent procedure events (newest last).
func (m *MME) Events(n int) []Event {
	m.evMu.Lock()
	defer m.evMu.Unlock()
	if n <= 0 || n > len(m.events) {
		n = len(m.events)
	}
	return append([]Event(nil), m.events[len(m.events)-n:]...)
}

func (m *MME) allocMMEID() uint32 {
	for {
		id := m.mmeIDs.Add(1)
		if id != 0 && m.ues.byMME(id) == nil {
			return id
		}
	}
}

func (m *MME) allocTEID() uint32 {
	for {
		t := m.teids.Add(1)
		if t != 0 && m.ues.byS11TEID(t) == nil {
			return t
		}
	}
}

func (m *MME) operatorForIMSI(imsi string) *operator {
	var best *operator
	bestLen := 0
	for _, o := range m.ops {
		for _, p := range o.cfg.Prefixes() {
			if strings.HasPrefix(imsi, p) && len(p) > bestLen {
				best, bestLen = o, len(p)
			}
		}
	}
	return best
}

func (m *MME) operatorForPLMN(p ident.PLMN) *operator {
	for _, o := range m.ops {
		if o.plmn == p {
			return o
		}
	}
	return nil
}

func (m *MME) servesTAI(t ident.TAI) bool {
	o := m.operatorForPLMN(t.PLMN)
	return o != nil && o.cfg.ServesTAC(t.TAC)
}

func (m *MME) ownsGUTI(g ident.GUTI) bool {
	if g.MMEGI != m.cfg.MME.GroupID || g.MMEC != m.cfg.MME.Code {
		return false
	}
	return m.operatorForPLMN(g.PLMN) != nil
}

func (m *MME) servedGUMMEIs() []s1ap.ServedGUMMEI {
	sg := s1ap.ServedGUMMEI{MMEGIs: []uint16{m.cfg.MME.GroupID}, MMECs: []uint8{m.cfg.MME.Code}}
	for _, o := range m.ops {
		if len(sg.PLMNs) < 32 {
			sg.PLMNs = append(sg.PLMNs, o.plmn)
		}
	}
	return []s1ap.ServedGUMMEI{sg}
}

// ---- gateway selection, health and restoration ----

func gwAllowed(g *config.Gateway, o *operator) bool {
	if len(g.Operators) == 0 || o == nil {
		return true
	}
	for _, a := range g.Operators {
		if strings.EqualFold(a, o.cfg.Name) || a == o.plmn.String() || a == o.plmn.Prefix() {
			return true
		}
	}
	return false
}

func (m *MME) orderGateways(list []config.Gateway, keep func(*config.Gateway) bool) []*config.Gateway {
	var primary, backup, down []*config.Gateway
	for i := range list {
		g := &list[i]
		if g.IP() == nil || !keep(g) {
			continue
		}
		switch {
		case m.s11 != nil && !m.s11.PathUp(g.IP()):
			down = append(down, g)
		case g.Backup:
			backup = append(backup, g)
		default:
			primary = append(primary, g)
		}
	}
	order := func(gs []*config.Gateway) {
		seed := m.rr.Add(1)
		sort.SliceStable(gs, func(i, j int) bool {
			if gs[i].Priority != gs[j].Priority {
				return gs[i].Priority < gs[j].Priority
			}
			wi, wj := max(gs[i].Weight, 1), max(gs[j].Weight, 1)
			hi := (seed*2654435761 + uint64(i)) % uint64(wi+wj)
			return hi < uint64(wi)
		})
	}
	order(primary)
	order(backup)
	order(down)
	return append(append(primary, backup...), down...)
}

// selectSGWs returns S11 candidates for a UE in tai.
func (m *MME) selectSGWs(o *operator, tai ident.TAI) []*config.Gateway {
	return m.orderGateways(m.cfg.Gateways.SGW, func(g *config.Gateway) bool {
		return gwAllowed(g, o) && config.InRanges(g.TACs, tai.TAC)
	})
}

// selectPGWs returns S5/S8 PGW-C candidates.
func (m *MME) selectPGWs(o *operator, apn string, tai ident.TAI, sub *diameter.APNConfig) []net.IP {
	var out []net.IP
	if m.cfg.Gateways.UseSubscribedPGW && sub != nil && sub.PGW != nil {
		out = append(out, sub.PGW)
	}
	for _, g := range m.orderGateways(m.cfg.Gateways.PGW, func(g *config.Gateway) bool {
		if !gwAllowed(g, o) || !config.InRanges(g.TACs, tai.TAC) {
			return false
		}
		if len(g.APNs) == 0 {
			return true
		}
		for _, a := range g.APNs {
			if a == "*" || strings.EqualFold(a, apn) {
				return true
			}
		}
		return false
	}) {
		if len(out) == 0 || !out[0].Equal(g.IP()) {
			out = append(out, g.IP())
		}
	}
	return out
}

func (m *MME) gatewayName(ip net.IP) string {
	for _, list := range [][]config.Gateway{m.cfg.Gateways.SGW, m.cfg.Gateways.PGW} {
		for _, g := range list {
			if g.IP().Equal(ip) {
				return g.Name
			}
		}
	}
	return ip.String()
}

func (m *MME) monitorGateway(g config.Gateway) {
	ip := g.IP()
	if ip == nil || m.s11 == nil {
		return
	}
	m.monMu.Lock()
	defer m.monMu.Unlock()
	if _, ok := m.monitors[ip.String()]; ok {
		return
	}
	ctx, cancel := context.WithCancel(m.ctx)
	m.monitors[ip.String()] = cancel
	interval := time.Duration(m.cfg.Gateways.EchoIntervalSec) * time.Second
	go m.s11.Monitor(ctx, &net.UDPAddr{IP: ip, Port: 2123}, interval)
}

// monitorPeer runs GTP-C echo towards an S10/N26 peer so its state shows
// in the UI and failures are detected before a UE needs the peer.
func (m *MME) monitorPeer(p *poolPeer) {
	if m.s11 == nil {
		return
	}
	key := p.addr.String()
	m.monMu.Lock()
	defer m.monMu.Unlock()
	if _, ok := m.monitors[key]; ok {
		return
	}
	ctx, cancel := context.WithCancel(m.ctx)
	m.monitors[key] = cancel
	go m.s11.Monitor(ctx, p.addr, time.Duration(m.cfg.Gateways.EchoIntervalSec)*time.Second)
}

// GatewayState is the UI view of a gateway.
type GatewayState struct {
	LastEchoResponse time.Time `json:"last_echo_response"`
	Name             string    `json:"name"`
	Role             string    `json:"role"`
	Address          string    `json:"address"`
	Up               bool      `json:"up"`
	Backup           bool      `json:"backup"`
	Recovery         int       `json:"recovery"`
	Restarts         int       `json:"restarts"`
	LastSeen         time.Time `json:"last_seen"`
	Sessions         int       `json:"sessions"`
}

// GatewayStatus reports gateway health.
func (m *MME) GatewayStatus() []GatewayState {
	paths := map[string]gtpv2.PathState{}
	if m.s11 != nil {
		for _, p := range m.s11.Paths() {
			paths[p.Peer] = p
		}
	}
	sessions := m.ues.sessionsByGateway()
	var out []GatewayState
	add := func(role string, list []config.Gateway) {
		for _, g := range list {
			p, ok := paths[g.Address]
			st := GatewayState{Name: g.Name, Role: role, Address: g.Address, Backup: g.Backup, Up: true, Recovery: -1}
			if ok {
				st.LastEchoResponse = p.LastEchoResponse
				st.Up, st.Recovery, st.Restarts, st.LastSeen = p.Up, p.Recovery, p.Restarts, p.LastSeen
			} else if role == "pgw" {
				st.Up = true
			}
			st.Sessions = sessions[g.Address]
			out = append(out, st)
		}
	}
	add("sgw", m.cfg.Gateways.SGW)
	add("pgw", m.cfg.Gateways.PGW)
	return out
}

// onGatewayPath reacts to SGW path failure or restart (TS 23.007): the
// sessions anchored there are lost, so affected UEs are detached with
// "re-attach required" and come back through a healthy (backup) gateway.
func (m *MME) onGatewayPath(ev gtpv2.PathEvent) {
	if m.isPoolPeer(ev.Peer) {
		p := m.peerByAddr(&net.UDPAddr{IP: ev.Peer})
		switch {
		case ev.Restarted:
			m.log.Warn("pool peer restarted", "peer", p.name(), "address", ev.Peer)
			m.event("", "peer-restart", "warning", p.name())
		case !ev.Up:
			m.log.Warn("pool peer unreachable", "peer", p.name(), "address", ev.Peer)
			m.event("", "peer-down", "failure", p.name())
		default:
			m.log.Info("pool peer reachable", "peer", p.name(), "address", ev.Peer)
			m.event("", "peer-up", "success", p.name())
		}
		return
	}
	name := m.gatewayName(ev.Peer)
	switch {
	case ev.Restarted:
		m.log.Warn("gateway restart detected", "gateway", name, "peer", ev.Peer, "old", ev.OldCounter, "new", ev.NewCounter)
		m.event("", "gateway-restart", "warning", name)
	case !ev.Up:
		m.log.Error("gateway path down", "gateway", name, "peer", ev.Peer)
		m.event("", "gateway-down", "failure", name)
	default:
		m.log.Info("gateway path up", "gateway", name, "peer", ev.Peer)
		m.event("", "gateway-up", "success", name)
		return
	}
	for _, u := range m.ues.all() {
		if u.usesGateway(ev.Peer) {
			u.post(&evGatewayFailure{peer: ev.Peer, restart: ev.Restarted})
		}
	}
}

// ---- S11 request routing ----

func responseType(req uint8) uint8 {
	switch req {
	case gtpv2.CreateBearerRequest, gtpv2.UpdateBearerRequest, gtpv2.DeleteBearerRequest,
		gtpv2.DownlinkDataNotification, gtpv2.DeletePDNConnectionSetRequest, gtpv2.PGWRestartNotification:
		return req + 1
	}
	return 0
}

func (m *MME) onS11Request(peer *net.UDPAddr, req *gtpv2.Message) *gtpv2.Message {
	m.met.s11.With("rx", gtpv2.MsgName(req.Type)).Inc()
	if req.Type == gtpv2.SuspendNotification && m.isSGSN(peer) {
		return m.onS3Suspend(peer, req)
	}
	if gtpv2.IsS10(req.Type) && (req.TEID == 0 || m.ues.byS11TEID(req.TEID) == nil) {
		return m.onS10Initial(peer, req)
	}
	switch req.Type {
	case gtpv2.PGWRestartNotification:
		pgw := gtpv2.FindIE(req.IEs, gtpv2.IEIPAddress, 0)
		if pgw != nil && len(pgw.Data) >= 4 {
			ip := net.IP(pgw.Data)
			m.log.Warn("PGW restart notification", "pgw", ip, "from", peer)
			for _, u := range m.ues.all() {
				if u.usesGateway(ip) {
					u.post(&evGatewayFailure{peer: ip, restart: true, pgwOnly: true})
				}
			}
		}
		return gtpv2.New(gtpv2.PGWRestartNotificationAck, 0, true, gtpv2.Cause(gtpv2.CauseAccepted))
	case gtpv2.DeletePDNConnectionSetRequest:
		return gtpv2.New(gtpv2.DeletePDNConnectionSetResponse, 0, true, gtpv2.Cause(gtpv2.CauseAccepted))
	}
	u := m.ues.byS11TEID(req.TEID)
	if u == nil {
		if rt := responseType(req.Type); rt != 0 {
			return gtpv2.New(rt, 0, true, gtpv2.Cause(gtpv2.CauseContextNotFound))
		}
		return nil
	}
	u.post(&evS11{peer: peer, msg: req})
	return nil
}

func (m *MME) replyS11(peer *net.UDPAddr, req, rsp *gtpv2.Message) {
	m.met.s11.With("tx", gtpv2.MsgName(rsp.Type)).Inc()
	m.s11.Reply(peer, req, rsp)
}

func (m *MME) s11Request(ctx context.Context, peer *net.UDPAddr, req *gtpv2.Message) (*gtpv2.Message, error) {
	t0 := time.Now()
	name := gtpv2.MsgName(req.Type)
	m.met.s11.With("tx", name).Inc()
	rsp, err := m.s11.Request(ctx, peer, req)
	m.met.s11Lat.Since(t0, name)
	if err == nil {
		m.met.s11.With("rx", gtpv2.MsgName(rsp.Type)).Inc()
	}
	return rsp, err
}

// ---- statistics ----

// Stats is a summary for dashboards and health.
type Stats struct {
	ENBs         int       `json:"enbs"`
	UEs          int       `json:"ues"`
	Registered   int       `json:"registered"`
	Deregistered int       `json:"deregistered"`
	Connected    int       `json:"connected"`
	Idle         int       `json:"idle"`
	PDNs         int       `json:"pdns"`
	Bearers      int       `json:"bearers"`
	Overloaded   bool      `json:"overloaded"`
	Draining     bool      `json:"draining"`
	StartedAt    time.Time `json:"started_at"`
	Restart      uint8     `json:"gtp_restart_counter"`
}

// Stats computes current counts from UE summaries.
func (m *MME) Stats() Stats {
	s := Stats{ENBs: len(m.ENBs()), Overloaded: m.overloaded.Load(), Draining: m.draining.Load(), StartedAt: m.started, Restart: m.restart}
	for _, u := range m.ues.all() {
		sum := u.Summary()
		if sum == nil {
			continue
		}
		s.UEs++
		if sum.EMM == "REGISTERED" {
			s.Registered++
			if sum.ECM == "CONNECTED" {
				s.Connected++
			} else {
				s.Idle++
			}
		} else {
			s.Deregistered++
		}
		s.PDNs += len(sum.PDNs)
		for _, p := range sum.PDNs {
			s.Bearers += len(p.Bearers)
		}
	}
	return s
}

// ProcedureCounts returns procedure counters for the dashboard.
func (m *MME) ProcedureCounts() map[string]uint64 { return m.met.procs.Snapshot() }

func imsiIndex(imsi string) uint16 {
	v, _ := strconv.ParseUint(imsi, 10, 64)
	return uint16(v % 1024)
}

func be32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
