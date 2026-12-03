package mme

// S10 (MME pool) and N26 (5GS interworking) context transfer: the
// identification and context request procedures used when a UE arrives with
// a GUTI from another MME or AMF (TS 23.401 5.3.2.1, 5.3.3.1; TS 23.502
// 4.11.1.3) and the answering side when this MME is the old node.

import (
	"context"
	"fmt"
	"net"
	"time"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/nas"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
	"lodestarnetworks.co.uk/mme/internal/sec"
)

// ---- pool peers ----

type poolPeer struct {
	cfg   config.PoolPeer
	addr  *net.UDPAddr
	plmns []ident.PLMN
}

func newPoolPeers(list []config.PoolPeer) []*poolPeer {
	var out []*poolPeer
	for _, c := range list {
		a, err := c.GTPAddr()
		if err != nil {
			continue
		}
		p := &poolPeer{cfg: c, addr: a}
		for _, s := range c.PLMNs {
			if pl, err := ident.ParsePLMN(s); err == nil {
				p.plmns = append(p.plmns, pl)
			}
		}
		out = append(out, p)
	}
	return out
}

func (p *poolPeer) name() string {
	if p == nil {
		return ""
	}
	return p.cfg.Name
}

func (p *poolPeer) isAMF() bool { return p != nil && p.cfg.IsAMF() }

func (p *poolPeer) plmnOK(pl ident.PLMN) bool {
	if len(p.plmns) == 0 {
		return true
	}
	for _, x := range p.plmns {
		if x == pl {
			return true
		}
	}
	return false
}

// ownsGUTI reports whether the GUTI was allocated by this peer. For an AMF
// the GUTI is the mapped 5G-GUTI: MMEGI = AMF Region ID || 8 MSBs of the
// AMF Set ID, MMEC = 2 LSBs of the AMF Set ID || AMF Pointer (TS 23.003
// 2.8.2.2).
func (p *poolPeer) ownsGUTI(g ident.GUTI) bool {
	if !p.plmnOK(g.PLMN) {
		return false
	}
	if p.cfg.IsAMF() {
		return g.MMEGI == uint16(p.cfg.AMFRegion)<<8|p.cfg.AMFSet>>2 && g.MMEC>>6 == uint8(p.cfg.AMFSet&3)
	}
	if g.MMEGI != p.cfg.GroupID {
		return false
	}
	for _, c := range p.cfg.Codes {
		if uint8(c) == g.MMEC {
			return true
		}
	}
	return false
}

func (p *poolPeer) servesTA(pl ident.PLMN, tac uint32) bool {
	return len(p.cfg.TACs) > 0 && p.plmnOK(pl) && config.InRanges32(p.cfg.TACs, tac)
}

func epcDomain(p ident.PLMN) string {
	mnc := p.MNC()
	if len(mnc) == 2 {
		mnc = "0" + mnc
	}
	return fmt.Sprintf("mnc%s.mcc%s.3gppnetwork.org", mnc, p.MCC())
}

// lookupPeer resolves a 3GPP node FQDN (TS 23.003 19.4.2) to a GTP-C peer.
func (m *MME) lookupPeer(fqdn string) *poolPeer {
	ctx, cancel := context.WithTimeout(m.ctx, 2*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, fqdn)
	if err != nil || len(addrs) == 0 {
		m.log.Debug("pool peer DNS lookup failed", "fqdn", fqdn, "err", err)
		return nil
	}
	ip := addrs[0].IP
	for _, a := range addrs {
		if a.IP.To4() != nil {
			ip = a.IP
			break
		}
	}
	return &poolPeer{cfg: config.PoolPeer{Name: fqdn, Kind: "mme"}, addr: &net.UDPAddr{IP: ip, Port: 2123}}
}

// peerForGUTI finds the MME or AMF that allocated a GUTI.
func (m *MME) peerForGUTI(g ident.GUTI) *poolPeer {
	for _, p := range m.peers {
		if p.ownsGUTI(g) {
			return p
		}
	}
	if m.cfg.Pool.DNSDiscovery {
		return m.lookupPeer(fmt.Sprintf("mmec%02x.mmegi%04x.mme.epc.%s", g.MMEC, g.MMEGI, epcDomain(g.PLMN)))
	}
	return nil
}

// peerForTA finds the MME (or, with amf set, the AMF) serving a tracking area.
func (m *MME) peerForTA(pl ident.PLMN, tac uint32, amf bool) *poolPeer {
	for _, p := range m.peers {
		if p.isAMF() == amf && p.servesTA(pl, tac) {
			return p
		}
	}
	if !amf && m.cfg.Pool.DNSDiscovery {
		return m.lookupPeer(fmt.Sprintf("tac-lb%02x.tac-hb%02x.tac.epc.%s", tac&0xff, tac>>8&0xff, epcDomain(pl)))
	}
	return nil
}

// peerByAddr returns the configured peer at ip, or an ad-hoc one.
func (m *MME) peerByAddr(a *net.UDPAddr) *poolPeer {
	for _, p := range m.peers {
		if p.addr.IP.Equal(a.IP) {
			return p
		}
	}
	return &poolPeer{cfg: config.PoolPeer{Name: a.IP.String(), Kind: "mme"}, addr: a}
}

// PoolPeerState is a monitoring snapshot of a pool peer.
type PoolPeerState struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Address string `json:"address"`
	Up      bool   `json:"up"`
	Seen    bool   `json:"seen"`
}

// PoolStatus reports the configured S10/N26 peers and their GTP-C path state.
func (m *MME) PoolStatus() []PoolPeerState {
	paths := map[string]gtpv2.PathState{}
	if m.s11 != nil {
		for _, p := range m.s11.Paths() {
			paths[p.Peer] = p
		}
	}
	var out []PoolPeerState
	for _, p := range m.peers {
		kind := "mme"
		if p.isAMF() {
			kind = "amf"
		}
		ps, seen := paths[p.addr.IP.String()]
		out = append(out, PoolPeerState{Name: p.cfg.Name, Kind: kind, Address: p.addr.String(), Up: seen && ps.Up, Seen: seen})
	}
	return out
}

// ---- per-UE S10 state ----

type s10state struct {
	peer        *poolPeer
	local       uint32 // our S10 control TEID for this UE
	remote      uint32 // the peer's TEID
	transferred bool   // the UE now belongs to the peer
	sgwChanged  bool   // the peer moved the sessions to another SGW
}

func (u *UE) s10Bind(p *poolPeer) *s10state {
	if u.s10 == nil {
		u.s10 = &s10state{local: u.m.allocTEID()}
		u.m.ues.setTEID(u, u.s10.local)
	}
	u.s10.peer = p
	return u.s10
}

func (u *UE) s10Unbind() {
	if u.s10 == nil {
		return
	}
	u.m.ues.mu.Lock()
	if u.m.ues.teid[u.s10.local] == u {
		delete(u.m.ues.teid, u.s10.local)
	}
	u.m.ues.mu.Unlock()
	u.s10 = nil
}

func (u *UE) s10FTEID() gtpv2.FTEID {
	if u.s10 != nil && u.s10.peer.isSGSN() {
		return fteidFor(gtpv2.IfS3MME, u.s10.local, u.m.res.S11IP)
	}
	return fteidFor(gtpv2.IfS10MME, u.s10.local, u.m.res.S11IP)
}

func (u *UE) transferred() bool { return u.s10 != nil && u.s10.transferred }

// ---- exporting a context ----

// mmContext exports the EPS security context and UE parameters.
func (u *UE) mmContext() *gtpv2.MMContext {
	c := &gtpv2.MMContext{KSI: u.sec.KSI, IntAlg: u.sec.IntAlg, EncAlg: u.sec.EncAlg, DLCount: u.sec.DLCount,
		ULCount: u.sec.ULCount, KASME: u.sec.KASME, UENetCap: u.ueNetCap, MSNetCap: u.msNetCap, AddSecCap: u.nrSecCap}
	if len(u.drx) == 2 {
		c.DRX = u.drx
	}
	if u.IMEISV != "" {
		c.MEI = ident.EncodeTBCD(u.IMEISV)
	}
	if len(u.nh) == 32 {
		c.NH, c.NCC = u.nh, u.ncc
	}
	if u.sub != nil {
		c.SubAMBRUL, c.SubAMBRDL = uint32(u.sub.AMBRUL/1000), uint32(u.sub.AMBRDL/1000)
	}
	dl, ul := u.ueAMBR()
	c.UsedAMBRUL, c.UsedAMBRDL = uint32(ul/1000), uint32(dl/1000)
	return c
}

// pdnConnections exports the PDN connections with their bearers.
func (u *UE) pdnConnections() []*gtpv2.PDNConnection {
	var out []*gtpv2.PDNConnection
	for _, p := range u.pdns {
		pc := &gtpv2.PDNConnection{APN: p.APN, IPv4: p.IPv4, IPv6: p.IPv6, LinkedEBI: p.EBI, PGWC: p.PGWC,
			AMBRUL: p.AMBRUL, AMBRDL: p.AMBRDL, PDNType: p.Type}
		for _, b := range sortedBearers(p) {
			sgw, pgw := b.SGWU, b.PGWU
			bc := gtpv2.BearerContext{EBI: b.EBI, TFT: b.TFT, QoS: b.QoS, PGWU: &pgw}
			if sgw.TEID != 0 {
				bc.SGWU = &sgw
			}
			pc.Bearers = append(pc.Bearers, bc)
		}
		out = append(out, pc)
	}
	return out
}

func (u *UE) sgwFTEID() *gtpv2.IE {
	if u.s11 == nil {
		return nil
	}
	return gtpv2.FTEID{Interface: gtpv2.IfS11SGW, TEID: u.s11.remote, IPv4: u.s11.sgw.IP.To4()}.IE(1)
}

// ---- importing a context ----

// importSecurity installs a transferred EPS NAS security context.
func (u *UE) importSecurity(c *gtpv2.MMContext) {
	s := &nas.SecurityContext{KSI: c.KSI, KASME: append([]byte(nil), c.KASME...), IntAlg: c.IntAlg, EncAlg: c.EncAlg}
	s.DeriveKeys()
	s.ULCount, s.DLCount, s.Active = c.ULCount, c.DLCount, true
	u.sec, u.newSec, u.ksi = s, nil, c.KSI
	if len(c.NH) == 32 {
		u.nh, u.ncc = append([]byte(nil), c.NH...), c.NCC
	}
	if len(c.MEI) > 0 {
		u.IMEISV = ident.DecodeTBCD(c.MEI)
	}
}

// importMMContext installs the security context and the UE parameters.
func (u *UE) importMMContext(c *gtpv2.MMContext) {
	u.importSecurity(c)
	if len(c.UENetCap) > 0 {
		u.ueNetCap = c.UENetCap
	}
	if len(c.MSNetCap) > 0 {
		u.msNetCap = c.MSNetCap
	}
	if len(c.DRX) == 2 {
		u.drx = c.DRX
	}
	if len(c.AddSecCap) > 0 {
		u.nrSecCap = c.AddSecCap
	}
	if c.SubAMBRUL != 0 || c.SubAMBRDL != 0 {
		// Until UPDATE LOCATION returns the full subscription, keep the
		// subscribed UE-AMBR so handover and setup use the right limits.
		u.sub = &diameter.Subscription{AMBRUL: uint64(c.SubAMBRUL) * 1000, AMBRDL: uint64(c.SubAMBRDL) * 1000}
	}
}

// importPDNs installs transferred PDN connections.
func (u *UE) importPDNs(list []*gtpv2.PDNConnection) {
	u.pdns = nil
	for _, pc := range list {
		p := &PDN{APN: pc.APN, EBI: pc.LinkedEBI, Type: pc.PDNType, IPv4: pc.IPv4, IPv6: pc.IPv6, AMBRUL: pc.AMBRUL,
			AMBRDL: pc.AMBRDL, PGWC: pc.PGWC, Bearers: map[uint8]*Bearer{}, Created: time.Now(), pgwAddr: pc.PGWC.IP()}
		if p.IPv6 != nil {
			p.Prefix = 64
		}
		if p.Type == 0 {
			switch {
			case p.IPv4 != nil && p.IPv6 != nil:
				p.Type = nas.PDNIPv4v6
			case p.IPv6 != nil:
				p.Type = nas.PDNIPv6
			default:
				p.Type = nas.PDNIPv4
			}
		}
		for _, bc := range pc.Bearers {
			b := &Bearer{EBI: bc.EBI, QoS: bc.QoS, TFT: bc.TFT}
			if bc.SGWU != nil {
				b.SGWU = *bc.SGWU
			}
			if bc.PGWU != nil {
				b.PGWU = *bc.PGWU
			}
			p.Bearers[b.EBI] = b
		}
		u.pdns = append(u.pdns, p)
	}
}

// useSGW points the S11 tunnel at the SGW session the old node used.
func (u *UE) useSGW(f gtpv2.FTEID) {
	ip := f.IP()
	addr := &net.UDPAddr{IP: ip, Port: 2123}
	if u.s11 == nil {
		u.s11 = &tunnel{local: u.m.allocTEID()}
		u.m.ues.setTEID(u, u.s11.local)
	}
	u.s11.sgw, u.s11.name, u.s11.remote = addr, u.m.gatewayName(ip), f.TEID
	u.announceS11 = true
}

// sgwUsable reports whether this MME may keep using an SGW it inherited:
// it must be one of the configured SGWs, allowed for the operator and the
// current tracking area, and its GTP-C path must not be known to be down.
func (u *UE) sgwUsable(ip net.IP) bool {
	for i := range u.m.cfg.Gateways.SGW {
		g := &u.m.cfg.Gateways.SGW[i]
		if g.IP().Equal(ip) {
			return gwAllowed(g, u.op) && config.InRanges(g.TACs, u.tai.TAC) && (u.m.s11 == nil || u.m.s11.PathUp(ip))
		}
	}
	return false
}

func decodeIMSI(ie *gtpv2.IE) string {
	if ie == nil {
		return ""
	}
	return ident.DecodeTBCD(ie.Data)
}

// ---- new MME: fetch the context from the old MME/AMF ----

// contextFromPeer runs the context request procedure for a TAU with a GUTI
// allocated elsewhere (TS 23.401 5.3.3.1 steps 4-7). On success the UE is
// registered here with the transferred security context and PDN
// connections and e has been re-verified with that context.
func (u *UE) contextFromPeer(e *evNAS) bool {
	m := u.m
	id, err := nas.DecodeEPSMobileID(e.msg.Get(nas.FOldGUTI))
	if err != nil || id.Type != nas.IDGUTI || m.ownsGUTI(id.GUTI) {
		return false
	}
	peer := m.peerForGUTI(id.GUTI)
	if peer == nil {
		m.log.Info("TAU with a foreign GUTI and no pool peer for it", "guti", id.GUTI.String())
		return false
	}
	st := u.s10Bind(peer)
	req := gtpv2.New(gtpv2.ContextRequest, 0, true, gtpv2.GUTI(id.GUTI),
		gtpv2.CompleteRequest(gtpv2.CompleteTAURequest, e.pdu), u.s10FTEID().IE(0),
		gtpv2.U8IE(gtpv2.IERATType, 0, gtpv2.RATTypeEUTRAN), gtpv2.ServingNetwork(u.tai.PLMN))
	ctx, cancel := u.s11Context()
	defer cancel()
	rsp, err := m.s11Request(ctx, peer.addr, req)
	fail := func(why string) bool {
		m.log.Info("context transfer failed", "peer", peer.name(), "guti", id.GUTI.String(), "reason", why)
		m.event("", "context-transfer", "failure", fmt.Sprintf("from %s: %s", peer.name(), why))
		u.s10Unbind()
		return false
	}
	if err != nil {
		return fail(err.Error())
	}
	if c := rsp.Find(gtpv2.IECause, 0).U8(); !gtpv2.Accepted(c) {
		return fail(fmt.Sprintf("GTP cause %d", c))
	}
	imsi := decodeIMSI(rsp.Find(gtpv2.IEIMSI, 0))
	mm, err := gtpv2.ParseMMContext(rsp.Find(gtpv2.IEMMContextEPS, 0))
	sender, err2 := gtpv2.ParseFTEID(rsp.Find(gtpv2.IEFTEID, 0))
	nack := func(c uint8, why string) bool {
		m.s11.Acknowledge(peer.addr, rsp, gtpv2.New(gtpv2.ContextAcknowledge, sender.TEID, true, gtpv2.Cause(c)))
		return fail(why)
	}
	if imsi == "" || err != nil || err2 != nil {
		return nack(gtpv2.CauseMandatoryIEMissing, "incomplete context response")
	}
	var pdns []*gtpv2.PDNConnection
	for _, ie := range rsp.FindAll(gtpv2.IEPDNConnection, 0) {
		pc, err := gtpv2.ParsePDNConnection(ie)
		if err != nil {
			return nack(gtpv2.CauseMandatoryIEIncorrect, err.Error())
		}
		pdns = append(pdns, pc)
	}
	op := m.operatorForIMSI(imsi)
	if op == nil {
		return nack(gtpv2.CauseRequestRejected, "IMSI not served by any configured operator")
	}
	st.remote = sender.TEID
	sgwF, sgwErr := gtpv2.ParseFTEID(rsp.Find(gtpv2.IEFTEID, 1))
	u.op = op
	relocate := len(pdns) > 0 && (sgwErr != nil || !u.sgwUsable(sgwF.IP()))
	u.adoptTransferred(imsi)
	u.importMMContext(mm)
	u.importPDNs(pdns)
	if len(pdns) > 0 && !relocate {
		u.useSGW(sgwF)
	}
	u.emm, u.needULR = emmRegistered, true
	e.decoded, e.msg, e.integrity, e.err = false, nil, false, nil
	u.decode(e)
	ack := gtpv2.New(gtpv2.ContextAcknowledge, st.remote, true, gtpv2.Cause(gtpv2.CauseAccepted))
	if relocate {
		ack.Add(gtpv2.Flags(gtpv2.FlagSGWCI))
	}
	m.s11.Acknowledge(peer.addr, rsp, ack)
	kind := "S10"
	if peer.isAMF() {
		kind = "N26"
	}
	m.log.Info("context transferred in", "imsi", imsi, "from", peer.name(), "interface", kind, "pdns", len(pdns),
		"sgw_relocation", relocate, "verified", e.integrity)
	m.event(imsi, "context-transfer", "success", fmt.Sprintf("from %s over %s", peer.name(), kind))
	if relocate {
		if err := u.relocateSGW(); err != nil {
			m.log.Warn("SGW relocation after context transfer failed", "imsi", imsi, "err", err)
			u.pdns = nil
		}
	}
	return e.msg != nil
}

// identifyFromPeer runs the identification procedure for an attach with a
// GUTI allocated elsewhere (TS 23.401 5.3.2.1 step 3): the old node
// verifies the ATTACH REQUEST and returns the IMSI and security context.
func (u *UE) identifyFromPeer(e *evNAS, g ident.GUTI) {
	m := u.m
	peer := m.peerForGUTI(g)
	if peer == nil {
		return
	}
	req := gtpv2.New(gtpv2.IdentificationRequest, 0, true, gtpv2.GUTI(g),
		gtpv2.CompleteRequest(gtpv2.CompleteAttachRequest, e.pdu), gtpv2.IPAddress(0, m.res.S11IP),
		gtpv2.ServingNetwork(u.tai.PLMN))
	ctx, cancel := u.s11Context()
	defer cancel()
	rsp, err := m.s11Request(ctx, peer.addr, req)
	if err != nil {
		m.log.Info("identification request failed", "peer", peer.name(), "err", err)
		return
	}
	if c := rsp.Find(gtpv2.IECause, 0).U8(); !gtpv2.Accepted(c) {
		m.log.Info("identification rejected by old node", "peer", peer.name(), "cause", c)
		return
	}
	imsi := decodeIMSI(rsp.Find(gtpv2.IEIMSI, 0))
	if imsi == "" {
		return
	}
	u.adoptIMSI(imsi)
	if mm, err := gtpv2.ParseMMContext(rsp.Find(gtpv2.IEMMContextEPS, 0)); err == nil {
		u.importSecurity(mm)
		e.decoded, e.msg, e.integrity, e.err = false, nil, false, nil
		u.decode(e)
	}
	m.event(imsi, "identification", "success", "from "+peer.name())
}

// adoptTransferred indexes the UE by IMSI after a transfer; an older local
// context for the same IMSI is retired without touching its sessions, which
// now belong to this context.
func (u *UE) adoptTransferred(imsi string) {
	if u.IMSI == imsi {
		return
	}
	if old := u.m.ues.setIMSI(u, imsi); old != nil {
		old.post(&evReplaced{keepSessions: true})
	}
	u.IMSI = imsi
}

// announceMME tells the SGW about this MME's S11 endpoint after an MME
// change when no eNB tunnel update is pending (idle-mode TAU).
func (u *UE) announceMME() error {
	if u.s11 == nil || !u.announceS11 {
		return nil
	}
	tai, ecgi := u.tai, u.ecgi
	req := gtpv2.New(gtpv2.ModifyBearerRequest, u.s11.remote, true,
		fteidFor(gtpv2.IfS11MME, u.s11.local, u.m.res.S11IP).IE(0), gtpv2.ULI(&tai, &ecgi),
		gtpv2.U8IE(gtpv2.IERATType, 0, gtpv2.RATTypeEUTRAN))
	ctx, cancel := u.s11Context()
	defer cancel()
	rsp, err := u.m.s11Request(ctx, u.s11.sgw, req)
	if err != nil {
		return fmt.Errorf("modify bearer (MME change): %w", err)
	}
	if c := rsp.Find(gtpv2.IECause, 0).U8(); !gtpv2.Accepted(c) {
		return fmt.Errorf("modify bearer (MME change) rejected, GTP cause %d", c)
	}
	u.announceS11 = false
	return nil
}

// ---- old MME: answer the new node ----

// verifyPeerNAS checks the integrity of a NAS message a peer forwarded,
// using a copy of the security context so local counters are untouched.
func (u *UE) verifyPeerNAS(pdu []byte) (uint32, bool) {
	if u.sec == nil || len(pdu) < 7 {
		return 0, false
	}
	switch nas.SecurityHeaderType(pdu) {
	case nas.SHTIntegrity, nas.SHTIntegrityCiphered:
	default:
		return 0, false
	}
	c := *u.sec
	_, _, cnt, err := c.Open(pdu, sec.Uplink)
	return cnt, err == nil
}

func (u *UE) onS10(e *evS11) {
	switch e.msg.Type {
	case gtpv2.IdentificationRequest:
		u.answerIdentification(e)
	case gtpv2.ContextRequest:
		u.answerContextRequest(e)
	case gtpv2.ForwardAccessContextNotification:
		u.m.replyS11(e.peer, e.msg, gtpv2.New(gtpv2.ForwardAccessContextAck, u.peerTEID(), true, gtpv2.Cause(gtpv2.CauseContextNotFound)))
	case gtpv2.ForwardRelocationCompleteNotification:
		u.m.replyS11(e.peer, e.msg, gtpv2.New(gtpv2.ForwardRelocationCompleteAck, u.peerTEID(), true, gtpv2.Cause(gtpv2.CauseContextNotFound)))
	case gtpv2.RelocationCancelRequest:
		u.m.replyS11(e.peer, e.msg, gtpv2.New(gtpv2.RelocationCancelResponse, u.peerTEID(), true, gtpv2.Cause(gtpv2.CauseAccepted)))
	default:
		u.m.log.Info("unhandled S10 message", "imsi", u.IMSI, "msg", gtpv2.MsgName(e.msg.Type))
	}
}

func (u *UE) peerTEID() uint32 {
	if u.s10 == nil {
		return 0
	}
	return u.s10.remote
}

func (u *UE) answerIdentification(e *evS11) {
	m := u.m
	rsp := gtpv2.New(gtpv2.IdentificationResponse, 0, true)
	_, pdu, ok := gtpv2.ParseCompleteRequest(e.msg.Find(gtpv2.IECompleteRequest, 0))
	switch {
	case u.IMSI == "" || u.sec == nil || u.transferred():
		rsp.Add(gtpv2.Cause(gtpv2.CauseContextNotFound))
	case m.isSGSN(e.peer):
		cnt, verified := u.verifyNASToken(e.msg)
		if !verified {
			rsp.Add(gtpv2.Cause(gtpv2.CauseUserAuthFailed))
			break
		}
		rsp.Add(gtpv2.Cause(gtpv2.CauseAccepted), gtpv2.IMSI(u.IMSI), u.umtsContext(cnt).IE(0))
		m.event(u.IMSI, "identification", "answered", "for "+s3Label(m.peerByAddr(e.peer)))
	case !ok:
		rsp.Add(gtpv2.Cause(gtpv2.CauseMandatoryIEMissing))
	default:
		cnt, verified := u.verifyPeerNAS(pdu)
		if !verified {
			rsp.Add(gtpv2.Cause(gtpv2.CauseUserAuthFailed))
			break
		}
		mm := u.mmContext()
		mm.ULCount = cnt
		rsp.Add(gtpv2.Cause(gtpv2.CauseAccepted), gtpv2.IMSI(u.IMSI), mm.IE(0))
		m.event(u.IMSI, "identification", "answered", "for "+m.peerByAddr(e.peer).name())
	}
	m.replyS11(e.peer, e.msg, rsp)
}

func (u *UE) answerContextRequest(e *evS11) {
	m := u.m
	req := e.msg
	sender, err := gtpv2.ParseFTEID(req.Find(gtpv2.IEFTEID, 0))
	reject := func(c uint8, why string) {
		m.replyS11(e.peer, req, gtpv2.New(gtpv2.ContextResponse, sender.TEID, true, gtpv2.Cause(c)))
		m.log.Info("context request rejected", "imsi", u.IMSI, "peer", e.peer, "cause", c, "reason", why)
	}
	if err != nil {
		reject(gtpv2.CauseMandatoryIEMissing, "no sender F-TEID")
		return
	}
	if u.IMSI == "" || u.sec == nil || u.emm != emmRegistered || u.transferred() {
		reject(gtpv2.CauseContextNotFound, "no registered context")
		return
	}
	cnt := u.sec.ULCount
	sgsn := m.isSGSN(e.peer)
	if sgsn {
		c, verified := u.verifyNASToken(req)
		if !verified {
			reject(gtpv2.CauseUserAuthFailed, "NAS token in the P-TMSI signature does not match")
			return
		}
		cnt = c
	} else if _, pdu, ok := gtpv2.ParseCompleteRequest(req.Find(gtpv2.IECompleteRequest, 0)); ok {
		c, verified := u.verifyPeerNAS(pdu)
		if !verified {
			reject(gtpv2.CauseUserAuthFailed, "TAU request failed the integrity check")
			return
		}
		cnt = c
	}
	peer := m.peerByAddr(e.peer)
	st := u.s10Bind(peer)
	st.remote = sender.TEID
	var mmIE *gtpv2.IE
	if sgsn {
		mmIE = u.umtsContext(cnt).IE(0)
	} else {
		mm := u.mmContext()
		mm.ULCount = cnt
		mmIE = mm.IE(0)
	}
	rsp := gtpv2.New(gtpv2.ContextResponse, sender.TEID, true, gtpv2.Cause(gtpv2.CauseAccepted), gtpv2.IMSI(u.IMSI), mmIE)
	for _, pc := range u.pdnConnections() {
		rsp.Add(pc.IE(0))
	}
	rsp.Add(u.s10FTEID().IE(0))
	if f := u.sgwFTEID(); f != nil {
		rsp.Add(f)
	}
	rsp.Add(u.timeZoneIE(), gtpv2.U8IE(gtpv2.IERATType, 0, gtpv2.RATTypeEUTRAN))
	m.met.s11.With("tx", gtpv2.MsgName(rsp.Type)).Inc()
	ctx, cancel := u.s11Context()
	ack, err := m.s11.ReplyAwaitAck(ctx, e.peer, req, rsp)
	cancel()
	if err != nil {
		m.log.Warn("no context acknowledge; keeping the UE", "imsi", u.IMSI, "peer", peer.name(), "err", err)
		return
	}
	m.met.s11.With("rx", gtpv2.MsgName(ack.Type)).Inc()
	if c := ack.Find(gtpv2.IECause, 0).U8(); !gtpv2.Accepted(c) {
		m.log.Info("new node refused the context; keeping the UE", "imsi", u.IMSI, "peer", peer.name(), "cause", c)
		return
	}
	st.transferred = true
	// A 5G core has no SGW: after a move to an AMF the SGW session is
	// always released (TS 23.502 4.11.1.3.2).
	st.sgwChanged = gtpv2.HasFlag(ack.Find(gtpv2.IEIndication, 0), gtpv2.FlagSGWCI) || peer.isAMF()
	reason := "TAU at " + peer.name()
	if sgsn {
		reason = "routeing area update at " + s3Label(peer)
	}
	if peer.isAMF() {
		reason = "registration in 5GS via " + peer.name()
	}
	u.handOff(reason)
}

// handOff marks the context as handed to a peer: no more paging or
// mobility timers here; it is removed on CANCEL LOCATION from the HSS or
// when the guard timer expires.
func (u *UE) handOff(reason string) {
	u.paging = nil
	u.stopTimer(tPaging)
	u.stopTimer(tMobileReachable)
	u.stopTimer(tImplicitDetach)
	for _, w := range u.waitingConn {
		u.m.replyS11(w.peer, w.msg, gtpv2.New(responseType(w.msg.Type), u.remoteTEID(), true, gtpv2.Cause(gtpv2.CauseTemporarilyRejectedHO)))
	}
	u.waitingConn = nil
	if u.s1 != nil {
		u.releaseS1(s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNSuccessfulHandover})
	}
	u.emm, u.ecm = emmDeregistered, ecmIdle
	guard := time.Duration(max(u.m.cfg.Pool.TransferGuardSec, 1)) * time.Second
	u.startTimer(tTransfer, guard)
	u.m.log.Info("context handed over", "imsi", u.IMSI, "to", u.s10.peer.name(), "reason", reason, "sgw_changed", u.s10.sgwChanged)
	u.m.event(u.IMSI, "context-transfer", "handed-over", reason)
}

// finishTransfer removes a handed-over context. When the new node moved the
// sessions to another SGW, ours are deleted there without involving the
// PGW (operation indication not set, TS 23.401 5.3.3.1 step 18).
func (u *UE) finishTransfer(reason string) {
	if !u.transferred() {
		return
	}
	u.deleteIndirectTunnels()
	if u.s10.sgwChanged && u.s11 != nil {
		for _, p := range u.pdns {
			u.deleteSessionAtSGW(p, false)
		}
	}
	u.pdns = nil
	u.dropTunnel()
	u.s10Unbind()
	u.cancelTimers()
	u.m.ues.remove(u)
	u.m.log.Debug("handed-over context removed", "imsi", u.IMSI, "reason", reason)
}

// matchS10 matches a GTP request of one of the types on this UE's S10 TEID.
func (u *UE) matchS10(types ...uint8) func(event) bool {
	return func(ev event) bool {
		e, ok := ev.(*evS11)
		if !ok || u.s10 == nil || e.msg.TEID != u.s10.local {
			return false
		}
		for _, t := range types {
			if e.msg.Type == t {
				return true
			}
		}
		return false
	}
}

// ---- MME-level routing of S10/N26 requests without a TEID ----

func (m *MME) onS10Initial(peer *net.UDPAddr, req *gtpv2.Message) *gtpv2.Message {
	switch req.Type {
	case gtpv2.IdentificationRequest, gtpv2.ContextRequest:
		var u *UE
		if m.isSGSN(peer) {
			u = m.ueForSGSN(req)
		} else if g, err := gtpv2.ParseGUTI(req.Find(gtpv2.IEGUTI, 0)); err == nil && m.ownsGUTI(g) {
			u = m.ues.byMTMSI(g.MTMSI)
		} else if imsi := decodeIMSI(req.Find(gtpv2.IEIMSI, 0)); imsi != "" {
			u = m.ues.byIMSI(imsi)
		}
		if u == nil {
			rt := gtpv2.IdentificationResponse
			var teid uint32
			if req.Type == gtpv2.ContextRequest {
				rt = gtpv2.ContextResponse
				if f, err := gtpv2.ParseFTEID(req.Find(gtpv2.IEFTEID, 0)); err == nil {
					teid = f.TEID
				}
			}
			return gtpv2.New(rt, teid, true, gtpv2.Cause(gtpv2.CauseContextNotFound))
		}
		u.post(&evS11{peer: peer, msg: req})
	case gtpv2.ForwardRelocationRequest:
		imsi := decodeIMSI(req.Find(gtpv2.IEIMSI, 0))
		f, err := gtpv2.ParseFTEID(req.Find(gtpv2.IEFTEID, 0))
		if imsi == "" || err != nil {
			return gtpv2.New(gtpv2.ForwardRelocationResponse, f.TEID, true, gtpv2.Cause(gtpv2.CauseMandatoryIEMissing))
		}
		if m.draining.Load() || m.overloaded.Load() {
			return gtpv2.New(gtpv2.ForwardRelocationResponse, f.TEID, true, gtpv2.Cause(gtpv2.CauseNoResources))
		}
		u := m.ues.create(m)
		u.post(&evRelocation{peer: peer, msg: req})
	case gtpv2.ConfigurationTransferTunnel:
		m.onConfigurationTransferTunnel(req)
	case gtpv2.RelocationCancelRequest:
		if u := m.ues.byIMSI(decodeIMSI(req.Find(gtpv2.IEIMSI, 0))); u != nil {
			u.post(&evS11{peer: peer, msg: req})
			return nil
		}
		return gtpv2.New(gtpv2.RelocationCancelResponse, 0, true, gtpv2.Cause(gtpv2.CauseIMSINotKnown))
	default:
		if rt := s10ResponseType(req.Type); rt != 0 {
			return gtpv2.New(rt, 0, true, gtpv2.Cause(gtpv2.CauseContextNotFound))
		}
	}
	return nil
}

func s10ResponseType(t uint8) uint8 {
	switch t {
	case gtpv2.IdentificationRequest, gtpv2.ContextRequest, gtpv2.ForwardRelocationRequest,
		gtpv2.ForwardRelocationCompleteNotification, gtpv2.ForwardAccessContextNotification, gtpv2.RelocationCancelRequest:
		return t + 1
	}
	return 0
}

// isPoolPeer reports whether ip is a configured S10/N26 peer.
func (m *MME) isPoolPeer(ip net.IP) bool {
	for _, p := range m.peers {
		if p.addr.IP.Equal(ip) {
			return true
		}
	}
	return false
}

// kindLabel names the interface used with a peer.
func kindLabel(p *poolPeer) string {
	if p.isAMF() {
		return "N26"
	}
	if p.isSGSN() {
		return "S3"
	}
	return "S10"
}
