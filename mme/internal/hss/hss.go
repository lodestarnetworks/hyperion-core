// Package hss is a compact HSS (S6a server) used by the simulator's lab HSS
// (hyperion-sim hss) and the end-to-end test harness; the MME does not
// contain it. It keeps subscribers in a JSON file, generates
// MILENAGE EPS authentication vectors with SQN management and
// re-synchronisation, and answers AIR, ULR and PUR. Production networks
// should point the MME at their operational HSS instead.
package hss

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/sec"
)

// APN is one subscribed APN.
type APN struct {
	Name     string `json:"name"`
	PDNType  string `json:"pdn_type"` // ipv4 | ipv6 | ipv4v6
	QCI      uint32 `json:"qci"`
	ARP      uint32 `json:"arp"`
	AMBRUL   uint64 `json:"ambr_ul"`
	AMBRDL   uint64 `json:"ambr_dl"`
	StaticIP string `json:"static_ip,omitempty"`
	PGW      string `json:"pgw,omitempty"`
	// Non-IP APNs (pdn_type "non-ip"): "scef" delivers through an SCEF over
	// T6a, anything else over SGi.
	NonIPDelivery string `json:"non_ip_delivery,omitempty"`
	SCEFID        string `json:"scef_id,omitempty"`
	SCEFRealm     string `json:"scef_realm,omitempty"`
}

// Subscriber is one SIM subscription.
type Subscriber struct {
	IMSI     string `json:"imsi"`
	Name     string `json:"name,omitempty"`
	MSISDN   string `json:"msisdn,omitempty"`
	K        string `json:"k"`
	OPc      string `json:"opc,omitempty"`
	OP       string `json:"op,omitempty"`
	AMF      string `json:"amf,omitempty"`
	SQN      uint64 `json:"sqn"`
	AMBRUL   uint64 `json:"ambr_ul"`
	AMBRDL   uint64 `json:"ambr_dl"`
	APNs     []APN  `json:"apns"`
	Disabled bool   `json:"disabled,omitempty"`
	// NR restrictions (Access-Restriction-Data, TS 29.272 7.3.31).
	NRSecondaryNotAllowed bool      `json:"nr_secondary_not_allowed,omitempty"`
	NR5GSNotAllowed       bool      `json:"nr_5gs_not_allowed,omitempty"`
	LastSeen              time.Time `json:"last_seen,omitempty"`
	ServedBy              string    `json:"served_by,omitempty"`
}

// Validate checks keys and identifiers.
func (s *Subscriber) Validate() error {
	if !ident.ValidIMSI(s.IMSI) {
		return fmt.Errorf("invalid IMSI %q", s.IMSI)
	}
	if b, err := hex.DecodeString(s.K); err != nil || len(b) != 16 {
		return errors.New("K must be 32 hex digits")
	}
	if s.OPc == "" && s.OP == "" {
		return errors.New("either OPc or OP is required")
	}
	for _, v := range []string{s.OPc, s.OP} {
		if v != "" {
			if b, err := hex.DecodeString(v); err != nil || len(b) != 16 {
				return errors.New("OP/OPc must be 32 hex digits")
			}
		}
	}
	if s.AMF != "" {
		if b, err := hex.DecodeString(s.AMF); err != nil || len(b) != 2 {
			return errors.New("AMF must be 4 hex digits")
		}
	}
	if len(s.APNs) == 0 {
		return errors.New("at least one APN is required")
	}
	return nil
}

func (s *Subscriber) milenage() (*sec.Milenage, error) {
	k, _ := hex.DecodeString(s.K)
	var opc []byte
	if s.OPc != "" {
		opc, _ = hex.DecodeString(s.OPc)
	} else {
		op, _ := hex.DecodeString(s.OP)
		o, err := sec.OPc(k, op)
		if err != nil {
			return nil, err
		}
		opc = o[:]
	}
	return sec.NewMilenage(k, opc)
}

// HSS is the built-in subscriber server.
type HSS struct {
	mu    sync.Mutex
	subs  map[string]*Subscriber
	path  string
	dirty bool
	ID    *diameter.Identity
	log   *slog.Logger

	connMu sync.Mutex
	conns  map[string]*diameter.Conn // serving MMEs by Origin-Host
	sess   atomic.Uint64
}

// Open loads (or creates) the subscriber database at path.
func Open(path string, id *diameter.Identity, log *slog.Logger) (*HSS, error) {
	h := &HSS{subs: map[string]*Subscriber{}, path: path, ID: id, log: log, conns: map[string]*diameter.Conn{}}
	go h.flusher()
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return h, nil
	case err != nil:
		return nil, err
	}
	var list []*Subscriber
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	for _, s := range list {
		h.subs[s.IMSI] = s
	}
	return h, nil
}

func (h *HSS) saveLocked() error {
	list := make([]*Subscriber, 0, len(h.subs))
	for _, s := range h.subs {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].IMSI < list[j].IMSI })
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(h.path), 0o750); err != nil {
		return err
	}
	tmp := h.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, h.path)
}

// flusher persists SQN and last-seen updates in the background so
// authentication does not wait for disk writes. After a crash the UE
// re-synchronises SQN automatically (AUTS).
func (h *HSS) flusher() {
	for range time.Tick(500 * time.Millisecond) {
		h.mu.Lock()
		if h.dirty {
			if err := h.saveLocked(); err != nil {
				h.log.Error("hss: persist subscribers", "err", err)
			}
			h.dirty = false
		}
		h.mu.Unlock()
	}
}

// List returns all subscribers (keys redacted).
func (h *HSS) List() []Subscriber {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Subscriber, 0, len(h.subs))
	for _, s := range h.subs {
		c := *s
		c.K, c.OP, c.OPc = redact(c.K), redact(c.OP), redact(c.OPc)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IMSI < out[j].IMSI })
	return out
}

func redact(s string) string {
	if s == "" {
		return ""
	}
	return "********"
}

// Put adds or replaces a subscriber. Redacted key fields keep their old values.
func (h *HSS) Put(s Subscriber) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if old, ok := h.subs[s.IMSI]; ok {
		if s.K == "********" {
			s.K = old.K
		}
		if s.OPc == "********" {
			s.OPc = old.OPc
		}
		if s.OP == "********" {
			s.OP = old.OP
		}
		if s.SQN == 0 {
			s.SQN = old.SQN
		}
	}
	s.K, s.OPc, s.OP, s.AMF = strings.ToLower(s.K), strings.ToLower(s.OPc), strings.ToLower(s.OP), strings.ToLower(s.AMF)
	if err := s.Validate(); err != nil {
		return err
	}
	h.subs[s.IMSI] = &s
	return h.saveLocked()
}

// Delete removes a subscriber.
func (h *HSS) Delete(imsi string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.subs[imsi]; !ok {
		return os.ErrNotExist
	}
	delete(h.subs, imsi)
	return h.saveLocked()
}

// Count returns the number of subscribers.
func (h *HSS) Count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}

func sqnBytes(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return b[2:8]
}

// Handler serves S6a requests.
func (h *HSS) Handler() diameter.Handler {
	return func(c *diameter.Conn, req *diameter.Message) *diameter.Message {
		if req.App != diameter.AppS6a {
			return nil
		}
		switch req.Code {
		case diameter.CmdAIR:
			return h.air(req)
		case diameter.CmdULR:
			return h.ulr(req, c)
		case diameter.CmdPUR:
			return diameter.AnswerApp(h.ID, req, diameter.Success, false)
		case diameter.CmdNOR:
			// Alert-Reason: a UE is reachable for SMS again. A full HSS
			// would now alert the service centres (S6c ALR); the built-in
			// one has no service centre list, so it only acknowledges.
			return diameter.AnswerApp(h.ID, req, diameter.Success, false)
		}
		return nil
	}
}

func (h *HSS) air(req *diameter.Message) *diameter.Message {
	imsi := req.Find(diameter.AVPUserName, 0).String()
	visited := req.Find(diameter.AVPVisitedPLMNID, diameter.Vendor3GPP)
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.subs[imsi]
	if !ok || s.Disabled {
		h.log.Info("hss: AIR for unknown subscriber", "imsi", imsi)
		return diameter.AnswerApp(h.ID, req, diameter.ErrorUserUnknown, true)
	}
	if visited == nil || len(visited.Data) != 3 {
		return diameter.AnswerApp(h.ID, req, diameter.MissingAVP, false)
	}
	m, err := s.milenage()
	if err != nil {
		return diameter.AnswerApp(h.ID, req, diameter.AuthDataUnavailable, true)
	}
	n := 1
	reqInfo := req.Find(diameter.AVPRequestedEUTRANAuthInfo, diameter.Vendor3GPP).Children()
	if v := diameter.Find(reqInfo, diameter.AVPNumberOfRequestedVectors, diameter.Vendor3GPP); v != nil && v.Uint32() > 0 {
		n = int(min(v.Uint32(), 5))
	}
	if rs := diameter.Find(reqInfo, diameter.AVPReSynchronizationInfo, diameter.Vendor3GPP); rs != nil && len(rs.Data) == 30 {
		sqnMS, err := m.Resync(rs.Data[:16], rs.Data[16:])
		if err != nil {
			h.log.Warn("hss: resync MAC-S failure", "imsi", imsi)
			return diameter.AnswerApp(h.ID, req, diameter.AuthenticationRejected, false)
		}
		var full [8]byte
		copy(full[2:], sqnMS[:])
		s.SQN = binary.BigEndian.Uint64(full[:])
		h.log.Info("hss: SQN re-synchronised", "imsi", imsi, "sqn", s.SQN)
	}
	amf := []byte{0x80, 0x00}
	if s.AMF != "" {
		amf, _ = hex.DecodeString(s.AMF)
	}
	var vecs []*diameter.AVP
	for i := 0; i < n; i++ {
		s.SQN = (s.SQN + 32) & 0xffffffffffff
		var r [16]byte
		_, _ = rand.Read(r[:])
		v := m.GenerateVector(r[:], sqnBytes(s.SQN), amf, visited.Data)
		vecs = append(vecs, diameter.Group(diameter.AVPEUTRANVector, diameter.Vendor3GPP,
			diameter.U32(diameter.AVPItemNumber, diameter.Vendor3GPP, uint32(i+1)),
			diameter.Octets(diameter.AVPRAND, diameter.Vendor3GPP, v.RAND[:]),
			diameter.Octets(diameter.AVPXRES, diameter.Vendor3GPP, v.XRES),
			diameter.Octets(diameter.AVPAUTN, diameter.Vendor3GPP, v.AUTN[:]),
			diameter.Octets(diameter.AVPKASME, diameter.Vendor3GPP, v.KASME)))
	}
	h.dirty = true
	a := diameter.AnswerApp(h.ID, req, diameter.Success, false)
	return a.Add(diameter.Group(diameter.AVPAuthenticationInfo, diameter.Vendor3GPP, vecs...))
}

func pdnType(s string) uint32 {
	switch strings.ToLower(s) {
	case "ipv6":
		return diameter.PDNTypeIPv6
	case "ipv4v6":
		return diameter.PDNTypeIPv4v6
	case "non-ip", "nonip":
		return diameter.PDNTypeNonIP
	}
	return diameter.PDNTypeIPv4
}

func (h *HSS) ulr(req *diameter.Message, c *diameter.Conn) *diameter.Message {
	imsi := req.Find(diameter.AVPUserName, 0).String()
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.subs[imsi]
	if !ok || s.Disabled {
		return diameter.AnswerApp(h.ID, req, diameter.ErrorUserUnknown, true)
	}
	sub := &diameter.Subscription{MSISDN: s.MSISDN, NetworkAccessMode: 2, AMBRUL: s.AMBRUL, AMBRDL: s.AMBRDL, DefaultContext: 1}
	if s.NRSecondaryNotAllowed {
		sub.AccessRestriction |= 1 << 8
	}
	if s.NR5GSNotAllowed {
		sub.AccessRestriction |= 1 << 10
	}
	if sub.AMBRUL == 0 {
		sub.AMBRUL, sub.AMBRDL = 100_000_000, 200_000_000
	}
	for i, a := range s.APNs {
		cfg := diameter.APNConfig{ContextID: uint32(i + 1), Name: a.Name, PDNType: pdnType(a.PDNType),
			QCI: a.QCI, PriorityLevel: a.ARP, PreemptCap: 1, PreemptVuln: 1, AMBRUL: a.AMBRUL, AMBRDL: a.AMBRDL}
		if cfg.QCI == 0 {
			cfg.QCI = 9
		}
		if cfg.PriorityLevel == 0 {
			cfg.PriorityLevel = 8
		}
		if cfg.AMBRUL == 0 {
			cfg.AMBRUL, cfg.AMBRDL = sub.AMBRUL, sub.AMBRDL
		}
		if ip := net.ParseIP(a.StaticIP); ip != nil {
			cfg.StaticIPs = []net.IP{ip}
		}
		if ip := net.ParseIP(a.PGW); ip != nil {
			cfg.PGW = ip
		}
		if strings.EqualFold(a.NonIPDelivery, "scef") {
			cfg.NonIPDelivery, cfg.SCEFID, cfg.SCEFRealm = diameter.NonIPDeliverySCEF, a.SCEFID, a.SCEFRealm
		}
		sub.APNs = append(sub.APNs, cfg)
	}
	s.LastSeen = time.Now().UTC()
	if c != nil {
		old := s.ServedBy
		s.ServedBy = c.PeerHost
		h.track(c)
		if old != "" && old != c.PeerHost {
			typ := diameter.CancelMMEUpdate
			if f := req.Find(diameter.AVPULRFlags, diameter.Vendor3GPP); f != nil && f.Uint32()&diameter.ULRInitialAttach != 0 {
				typ = diameter.CancelInitialAttach
			}
			go h.cancelLocation(imsi, old, typ)
		}
	}
	h.dirty = true
	flags := uint32(1) // separation indication
	if r := req.Find(diameter.AVPSMSRegisterRequest, diameter.Vendor3GPP); r != nil && r.Uint32() != diameter.SMSRegistrationNotPreferred {
		for _, sf := range req.FindAll(diameter.AVPSupportedFeatures, diameter.Vendor3GPP) {
			ch := sf.Children()
			if diameter.Find(ch, diameter.AVPFeatureListID, diameter.Vendor3GPP).Uint32() == 2 &&
				diameter.Find(ch, diameter.AVPFeatureList, diameter.Vendor3GPP).Uint32()&diameter.FeatureSMSInMME != 0 {
				flags |= diameter.ULAMMERegisteredForSMS
			}
		}
	}
	a := diameter.AnswerApp(h.ID, req, diameter.Success, false)
	return a.Add(diameter.U32(diameter.AVPULAFlags, diameter.Vendor3GPP, flags), sub.AVP())
}

func (h *HSS) track(c *diameter.Conn) {
	h.connMu.Lock()
	h.conns[c.PeerHost] = c
	h.connMu.Unlock()
}

// cancelLocation tells the previously serving MME that the subscriber
// registered elsewhere (TS 29.272 5.2.1.2).
func (h *HSS) cancelLocation(imsi, host string, typ uint32) {
	h.connMu.Lock()
	c := h.conns[host]
	h.connMu.Unlock()
	if c == nil {
		h.log.Info("hss: previous MME not connected; cancel location skipped", "imsi", imsi, "mme", host)
		return
	}
	select {
	case <-c.Done():
		return
	default:
	}
	sid := fmt.Sprintf("%s;%d;clr", h.ID.OriginHost, h.sess.Add(1))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a, err := c.Request(ctx, diameter.CancelLocationRequest(h.ID, sid, imsi, host, c.PeerRealm, typ))
	if err == nil {
		err = a.Result()
	}
	if err != nil {
		h.log.Warn("hss: cancel location failed", "imsi", imsi, "mme", host, "err", err)
		return
	}
	h.log.Info("hss: cancel location sent", "imsi", imsi, "mme", host, "type", typ)
}

// Local returns a diameter.Handler-compatible in-process answerer so the
// MME can use the HSS without a network hop.
func (h *HSS) Local() func(req *diameter.Message) *diameter.Message {
	hd := h.Handler()
	return func(req *diameter.Message) *diameter.Message { return hd(nil, req) }
}
