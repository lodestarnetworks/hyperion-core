package mme

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/nas"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
)

func (u *UE) s11Context() (context.Context, context.CancelFunc) {
	t3 := time.Duration(max(u.m.cfg.Gateways.T3Ms, 500)) * time.Millisecond
	return context.WithTimeout(u.m.ctx, t3*time.Duration(max(u.m.cfg.Gateways.N3, 1)+2))
}

func (u *UE) remoteTEID() uint32 {
	if u.s11 == nil {
		return 0
	}
	return u.s11.remote
}

func (u *UE) ensureTunnel(g *config.Gateway) {
	addr := &net.UDPAddr{IP: g.IP(), Port: 2123}
	if u.s11 == nil {
		u.s11 = &tunnel{sgw: addr, name: g.Name, local: u.m.allocTEID()}
		u.m.ues.setTEID(u, u.s11.local)
		return
	}
	if len(u.pdns) == 0 {
		u.s11.sgw, u.s11.name, u.s11.remote = addr, g.Name, 0
	}
}

func (u *UE) dropTunnel() {
	if u.s11 == nil {
		return
	}
	u.m.ues.mu.Lock()
	if u.m.ues.teid[u.s11.local] == u {
		delete(u.m.ues.teid, u.s11.local)
	}
	u.m.ues.mu.Unlock()
	u.s11 = nil
}

func negotiatePDNType(req uint8, sub uint32) (uint8, uint8, bool) {
	if sub == diameter.PDNTypeNonIP || req == nas.PDNNonIP {
		if sub == diameter.PDNTypeNonIP && req == nas.PDNNonIP {
			return gtpv2.PDNNonIP, 0, true
		}
		return 0, nas.ESMUnknownPDNType, false
	}
	if req == 0 || req > 3 {
		req = nas.PDNIPv4
	}
	switch sub {
	case diameter.PDNTypeIPv4:
		switch req {
		case nas.PDNIPv6:
			return 0, nas.ESMPDNTypeIPv4Only, false
		case nas.PDNIPv4v6:
			return gtpv2.PDNIPv4, nas.ESMPDNTypeIPv4Only, true
		}
		return gtpv2.PDNIPv4, 0, true
	case diameter.PDNTypeIPv6:
		switch req {
		case nas.PDNIPv4:
			return 0, nas.ESMPDNTypeIPv6Only, false
		case nas.PDNIPv4v6:
			return gtpv2.PDNIPv6, nas.ESMPDNTypeIPv6Only, true
		}
		return gtpv2.PDNIPv6, 0, true
	case diameter.PDNTypeIPv4OrIPv6:
		if req == nas.PDNIPv4v6 {
			return gtpv2.PDNIPv4, nas.ESMSingleAddressBearersOnly, true
		}
	}
	return req, 0, true
}

func esmCauseForGTP(c uint8) uint8 {
	switch c {
	case gtpv2.CauseMissingOrUnknownAPN:
		return nas.ESMUnknownAPN
	case gtpv2.CausePreferredPDNTypeNotSup:
		return nas.ESMUnknownPDNType
	case gtpv2.CauseAllDynamicAddrOccupied, gtpv2.CauseNoResources, gtpv2.CauseAPNCongestion, gtpv2.CauseNoMemory:
		return nas.ESMInsufficientResources
	case gtpv2.CauseUserAuthFailed:
		return nas.ESMUserAuthFailed
	case gtpv2.CauseAPNAccessDenied:
		return nas.ESMServiceOptionNotSubscribed
	case gtpv2.CauseMultiplePDNNotAllowed:
		return nas.ESMMultiplePDNSameAPN
	case gtpv2.CauseRequestRejected:
		return nas.ESMRejectedUnspecified
	}
	return nas.ESMRejectedByGW
}

func (u *UE) pdnByAPN(apn string) *PDN {
	for _, p := range u.pdns {
		if strings.EqualFold(p.APN, apn) {
			return p
		}
	}
	return nil
}

// createPDN establishes a PDN connection over S11 with SGW/PGW failover.
// It returns the PDN and an ESM cause to signal with the activation (e.g.
// #50 when only IPv4 was granted).
func (u *UE) createPDN(apn string, reqType uint8, uePCO []byte, emergency bool) (*PDN, uint8, error) {
	var cfg *diameter.APNConfig
	if emergency {
		if u.op == nil || !u.op.cfg.Emergency.Enabled || u.op.cfg.Emergency.APN == "" {
			return nil, 0, &procErr{esm: nas.ESMServiceOptionNotSupported, msg: "emergency bearer services not enabled"}
		}
		cfg = &diameter.APNConfig{Name: u.op.cfg.Emergency.APN, PDNType: diameter.PDNTypeIPv4, QCI: 5, PriorityLevel: 1,
			PreemptCap: 0, PreemptVuln: 1, AMBRUL: 1_000_000, AMBRDL: 1_000_000, PGW: net.ParseIP(u.op.cfg.Emergency.PGW)}
	} else {
		if u.sub == nil {
			return nil, 0, &procErr{esm: nas.ESMRejectedUnspecified, msg: "no subscription data"}
		}
		if apn == "" {
			cfg = u.sub.DefaultAPN()
		} else {
			cfg = u.sub.FindAPN(apn)
		}
		if cfg == nil {
			return nil, 0, &procErr{esm: nas.ESMUnknownAPN, msg: fmt.Sprintf("APN %q not subscribed", apn)}
		}
	}
	name := cfg.Name
	if name == "*" {
		name = apn
	}
	if name == "" {
		return nil, 0, &procErr{esm: nas.ESMUnknownAPN, msg: "no APN"}
	}
	if u.pdnByAPN(name) != nil {
		return nil, 0, &procErr{esm: nas.ESMMultiplePDNSameAPN, msg: "PDN connection to " + name + " already exists"}
	}
	ebi := u.freeEBI()
	if ebi == 0 {
		return nil, 0, &procErr{esm: nas.ESMMaxBearersReached, msg: "no free EPS bearer identity"}
	}
	if cfg.SCEFBased() {
		if reqType != nas.PDNNonIP {
			return nil, 0, &procErr{esm: nas.ESMUnknownPDNType, msg: "APN " + name + " is non-IP"}
		}
		return u.createSCEFPDN(cfg, name, ebi)
	}
	imsV6 := u.admitIMSIPv6(name, cfg, reqType, uePCO, emergency)
	subType := cfg.PDNType
	if u.m.cfg.NAS.IMSIPv6PolicyFile != "" && imsOrVoice(name, cfg.QCI) && !imsV6 {
		subType = diameter.PDNTypeIPv4
	}
	pdnType, neg, ok := negotiatePDNType(reqType, subType)
	if !ok {
		return nil, 0, &procErr{esm: neg, msg: "requested PDN type not allowed by subscription"}
	}
	var sgws []*config.Gateway
	if u.s11 != nil && len(u.pdns) > 0 {
		sgws = []*config.Gateway{{Name: u.s11.name, Address: u.s11.sgw.IP.String()}}
	} else {
		sgws = u.m.selectSGWs(u.op, u.tai)
	}
	pgws := u.m.selectPGWs(u.op, name, u.tai, cfg)
	if len(sgws) == 0 {
		return nil, 0, &procErr{esm: nas.ESMNetworkFailure, msg: fmt.Sprintf("no SGW configured for operator %s TAC %d", u.op.name(), u.tai.TAC)}
	}
	if len(pgws) == 0 {
		return nil, 0, &procErr{esm: nas.ESMNetworkFailure, msg: "no PGW configured for APN " + name}
	}
	var lastErr error = errors.New("no gateway answered")
	for _, sg := range sgws {
		u.ensureTunnel(sg)
		for _, pg := range pgws {
			pdn, cause, err := u.sendCSR(cfg, name, pdnType, pg, ebi, uePCO, emergency, imsV6)
			if err == nil {
				if neg == 0 {
					switch cause {
					case gtpv2.CauseNewPDNTypeNetworkPref:
						neg = nas.ESMPDNTypeIPv4Only
						if pdn.Type == gtpv2.PDNIPv6 {
							neg = nas.ESMPDNTypeIPv6Only
						}
					case gtpv2.CauseNewPDNTypeSingleAddr:
						neg = nas.ESMSingleAddressBearersOnly
					}
				}
				u.pdns = append(u.pdns, pdn)
				if emergency {
					u.reportEmergency(diameter.EventEmergencyOrigination)
				}
				return pdn, neg, nil
			}
			lastErr = err
			if errors.Is(err, gtpv2.ErrTimeout) {
				u.m.log.Warn("SGW not responding; trying next gateway", "sgw", sg.Name, "imsi", u.IMSI)
				break
			}
			if cause == gtpv2.CauseRemotePeerNotResponding {
				u.m.log.Warn("PGW not responding; trying next gateway", "pgw", pg, "imsi", u.IMSI)
				continue
			}
			if len(u.pdns) == 0 {
				u.dropTunnel()
			}
			return nil, 0, &procErr{esm: esmCauseForGTP(cause), msg: err.Error(), apnCongested: cause == gtpv2.CauseAPNCongestion}
		}
	}
	if len(u.pdns) == 0 {
		u.dropTunnel()
	}
	return nil, 0, &procErr{esm: nas.ESMNetworkFailure, msg: "create session failed: " + lastErr.Error()}
}

func fteidFor(iface uint8, teid uint32, ip net.IP) gtpv2.FTEID {
	f := gtpv2.FTEID{Interface: iface, TEID: teid}
	if ip.To4() != nil {
		f.IPv4 = ip.To4()
	} else {
		f.IPv6 = ip
	}
	return f
}

func (u *UE) apnIE(name string) *gtpv2.IE {
	if u.m.cfg.Gateways.APNWithOperatorID && u.op != nil {
		mnc := u.op.plmn.MNC()
		if len(mnc) == 2 {
			mnc = "0" + mnc
		}
		return gtpv2.APN(fmt.Sprintf("%s.mnc%s.mcc%s.gprs", name, mnc, u.op.plmn.MCC()))
	}
	return gtpv2.APN(name)
}

func (u *UE) timeZoneIE() *gtpv2.IE {
	now := time.Now()
	_, off := now.Zone()
	dst := uint8(0)
	if now.IsDST() {
		dst = 1
		off -= 3600
	}
	return gtpv2.UETimeZone(nas.EncodeTimeZone(off), dst)
}

func (u *UE) sendCSR(cfg *diameter.APNConfig, name string, pdnType uint8, pgw net.IP, ebi uint8, uePCO []byte, emergency, imsV6 bool) (*PDN, uint8, error) {
	m := u.m
	t := u.s11
	q := gtpv2.BearerQoS{QCI: uint8(cfg.QCI), PL: uint8(cfg.PriorityLevel), PCI: cfg.PreemptCap == 1, PVI: cfg.PreemptVuln == 1}
	paa := gtpv2.PAA{Type: pdnType}
	for _, ip := range cfg.StaticIPs {
		if ip.To4() != nil && (pdnType == gtpv2.PDNIPv4 || pdnType == gtpv2.PDNIPv4v6) {
			paa.IPv4 = ip
		} else if ip.To4() == nil {
			paa.IPv6, paa.PrefixLen = ip, 64
		}
	}
	o1, o2 := byte(0), byte(gtpv2.IndMSV)
	if pdnType == gtpv2.PDNIPv4v6 {
		o1 |= gtpv2.IndDAF
	}
	tai, ecgi := u.tai, u.ecgi
	req := gtpv2.New(gtpv2.CreateSessionRequest, t.remote, true,
		gtpv2.IMSI(u.IMSI), gtpv2.MSISDN(u.MSISDN), gtpv2.MEI(u.IMEISV), gtpv2.ULI(&tai, &ecgi),
		gtpv2.ServingNetwork(tai.PLMN), gtpv2.U8IE(gtpv2.IERATType, 0, gtpv2.RATTypeEUTRAN), u.csrIndication(o1, o2),
		fteidFor(gtpv2.IfS11MME, t.local, m.res.S11IP).IE(0), fteidFor(gtpv2.IfS5S8PGWC, 0, pgw).IE(1),
		u.apnIE(name), gtpv2.U8IE(gtpv2.IESelectionMode, 0, 0), gtpv2.U8IE(gtpv2.IEPDNType, 0, pdnType), paa.IE(),
		gtpv2.U8IE(gtpv2.IEAPNRestriction, 0, 0), gtpv2.AMBR(uint32(cfg.AMBRUL/1000), uint32(cfg.AMBRDL/1000)))
	if len(uePCO) > 0 {
		req.Add(gtpv2.Raw(gtpv2.IEPCO, 0, uePCO))
	}
	if u.cpCIoT {
		req.Add(gtpv2.Grouped(gtpv2.IEBearerContext, 0, gtpv2.EBI(0, ebi), q.IE(),
			fteidFor(ifS11UMME, u.cpTEID(), m.res.S11IP).IE(7)))
	} else {
		req.Add(gtpv2.Grouped(gtpv2.IEBearerContext, 0, gtpv2.EBI(0, ebi), q.IE()))
	}
	if len(u.pdns) == 0 {
		req.Add(gtpv2.Recovery(m.restart))
	}
	req.Add(u.timeZoneIE())
	ctx, cancel := u.s11Context()
	defer cancel()
	rsp, err := m.s11Request(ctx, t.sgw, req)
	if err != nil {
		return nil, 0, err
	}
	if rsp.Type != gtpv2.CreateSessionResponse {
		return nil, 0, fmt.Errorf("unexpected %s", gtpv2.MsgName(rsp.Type))
	}
	cause := rsp.Find(gtpv2.IECause, 0).U8()
	if !gtpv2.Accepted(cause) {
		return nil, cause, fmt.Errorf("create session rejected by gateway (GTP cause %d)", cause)
	}
	sgwC, err := gtpv2.ParseFTEID(rsp.Find(gtpv2.IEFTEID, 0))
	if err != nil {
		return nil, gtpv2.CauseMandatoryIEMissing, errors.New("create session response without SGW S11 F-TEID")
	}
	t.remote = sgwC.TEID
	pgwC, _ := gtpv2.ParseFTEID(rsp.Find(gtpv2.IEFTEID, 1))
	alloc, err := gtpv2.ParsePAA(rsp.Find(gtpv2.IEPAA, 0))
	if u.m.cfg.NAS.IMSIPv6PolicyFile != "" && imsOrVoice(name, cfg.QCI) {
		if err != nil || !validIMSAllocation(pdnType, alloc, imsV6) {
			// The SGW accepted the Create. Release its linked EBI before rejecting
			// the PDN locally so a bad PAA cannot leave an untracked allocation.
			u.deleteSessionAtSGW(&PDN{EBI: ebi}, true)
			return nil, gtpv2.CauseSystemFailure, errors.New("gateway IMS address allocation conflicts with admission")
		}
	} else if err != nil {
		alloc = paa
	}
	ambrUL, ambrDL := gtpv2.ParseAMBR(rsp.Find(gtpv2.IEAMBR, 0))
	if ambrUL == 0 && ambrDL == 0 {
		ambrUL, ambrDL = uint32(cfg.AMBRUL/1000), uint32(cfg.AMBRDL/1000)
	}
	bc := rsp.Find(gtpv2.IEBearerContext, 0).Children()
	if bcause := gtpv2.FindIE(bc, gtpv2.IECause, 0); bcause != nil && !gtpv2.Accepted(bcause.U8()) {
		return nil, bcause.U8(), fmt.Errorf("default bearer rejected (GTP cause %d)", bcause.U8())
	}
	sgwU, err := gtpv2.ParseFTEID(gtpv2.FindIE(bc, gtpv2.IEFTEID, 0))
	var s11u *gtpv2.FTEID
	if f, e2 := gtpv2.ParseFTEID(gtpv2.FindIE(bc, gtpv2.IEFTEID, 6)); e2 == nil {
		s11u = &f
	}
	if err != nil && s11u == nil {
		return nil, gtpv2.CauseMandatoryIEMissing, errors.New("create session response without S1-U SGW F-TEID")
	}
	pgwU, _ := gtpv2.ParseFTEID(gtpv2.FindIE(bc, gtpv2.IEFTEID, 2))
	bq, err := gtpv2.ParseBearerQoS(gtpv2.FindIE(bc, gtpv2.IEBearerQoS, 0))
	if err != nil {
		bq = q
	}
	pdn := &PDN{IMSIPv6Allowed: imsV6, APN: name, EBI: ebi, Type: alloc.Type, IPv4: alloc.IPv4, IPv6: alloc.IPv6, Prefix: alloc.PrefixLen,
		AMBRUL: ambrUL, AMBRDL: ambrDL, PGWC: pgwC, PCO: rsp.Find(gtpv2.IEPCO, 0).DataOrNil(), Emergency: emergency,
		Created: time.Now(), pgwAddr: pgw,
		Bearers: map[uint8]*Bearer{ebi: {EBI: ebi, QoS: bq, SGWU: sgwU, PGWU: pgwU, S11U: s11u,
			ChargingID: gtpv2.FindIE(bc, gtpv2.IEChargingID, 0).U32()}}}
	if pdn.Type == 0 {
		pdn.Type = pdnType
	}
	return pdn, cause, nil
}

func ipv6IID(ip net.IP) []byte {
	if ip == nil || len(ip) != 16 {
		return nil
	}
	return ip[8:16]
}

func (u *UE) activateDefaultReq(p *PDN, pti uint8, esmCause uint8, uePCO []byte) *nas.Message {
	b := p.Bearers[p.EBI]
	req := nas.NewESM(nas.ActDefaultBearerReq, p.EBI, pti).
		Set(nas.FEPSQoS, nas.EncodeEPSQoS(nas.EPSQoS{QCI: b.QoS.QCI})).
		Set(nas.FAPN, nas.EncodeAPN(p.APN)).
		Set(nas.FPDNAddress, nas.EncodePDNAddress(nasPDNType(p.Type), p.IPv4, ipv6IID(p.IPv6))).
		Set(nas.FAPNAMBR, nas.EncodeAPNAMBR(uint64(p.AMBRDL), uint64(p.AMBRUL)))
	if esmCause != 0 {
		req.SetU8(nas.FESMCause, esmCause)
	}
	if pco := u.pcoForUE(p, uePCO); pco != nil {
		req.Set(nas.FPCO, pco)
	}
	if b.S11U != nil || p.SCEF != nil {
		req.SetU8(nas.FCPOnly, 1) // control plane only PDN connection
	}
	return req
}

// nasPDNType maps a GTPv2 PDN type to the NAS value (they differ for non-IP).
func nasPDNType(t uint8) uint8 {
	if t == gtpv2.PDNNonIP {
		return nas.PDNNonIP
	}
	return t
}

// pcoForUE returns the PGW's PCO, completed with operator DNS / P-CSCF
// addresses the UE asked for when the gateway did not supply them.
func (u *UE) pcoForUE(p *PDN, uePCO []byte) []byte {
	out := &nas.PCO{}
	if len(p.PCO) > 0 {
		if x, err := nas.ParsePCO(p.PCO); err == nil {
			out = x
		}
	}
	req, _ := nas.ParsePCO(uePCO)
	if req != nil && u.op != nil {
		var v4dns, v6dns, v4p, v6p []net.IP
		for _, ip := range u.op.dns {
			if ip.To4() != nil {
				v4dns = append(v4dns, ip)
			} else {
				v6dns = append(v6dns, ip)
			}
		}
		for _, ip := range u.op.pcscf {
			if ip.To4() != nil {
				v4p = append(v4p, ip)
			} else {
				v6p = append(v6p, ip)
			}
		}
		for _, it := range req.Items {
			switch it.ID {
			case nas.PCODNSv4:
				if !out.Has(nas.PCODNSv4) {
					for _, ip := range v4dns {
						out.Add(nas.PCODNSv4, ip.To4())
					}
				}
			case nas.PCODNSv6:
				if !out.Has(nas.PCODNSv6) {
					for _, ip := range v6dns {
						out.Add(nas.PCODNSv6, ip.To16())
					}
				}
			case nas.PCOPCSCFv4:
				if !out.Has(nas.PCOPCSCFv4) {
					for _, ip := range v4p {
						out.Add(nas.PCOPCSCFv4, ip.To4())
					}
				}
			case nas.PCOPCSCFv6:
				if !out.Has(nas.PCOPCSCFv6) {
					for _, ip := range v6p {
						out.Add(nas.PCOPCSCFv6, ip.To16())
					}
				}
			case nas.PCOIPCP:
				if it.RequestsIPCPDNS() && !out.Has(nas.PCOIPCP) && !out.Has(nas.PCODNSv4) && len(v4dns) > 0 {
					out.Add(nas.PCOIPCP, nas.IPCPDNSNak(it.Data[1], v4dns))
				}
			}
		}
	}
	if u.m.cfg.NAS.IMSIPv6PolicyFile != "" && imsOrVoice(p.APN, 0) {
		// Match P-CSCF discovery to the actually granted address family even
		// if the PGW supplied both options or operator fallback adds one.
		allowed := out.Items[:0]
		for _, option := range out.Items {
			if option.ID == nas.PCOPCSCFv6 && (!p.IMSIPv6Allowed || p.Type == gtpv2.PDNIPv4) ||
				option.ID == nas.PCOPCSCFv4 && p.Type == gtpv2.PDNIPv6 {
				continue
			}
			allowed = append(allowed, option)
		}
		out.Items = allowed
	}
	if len(out.Items) == 0 {
		return nil
	}
	return out.Encode()
}

// modifyBearers sends MODIFY BEARER REQUEST with the eNB S1-U endpoints.
func (u *UE) modifyBearers(bearers []*Bearer, withULI bool) error {
	if u.s11 == nil {
		return nil
	}
	var bcs []*gtpv2.IE
	for _, b := range bearers {
		if b.ENBU != nil {
			bcs = append(bcs, gtpv2.Grouped(gtpv2.IEBearerContext, 0, gtpv2.EBI(0, b.EBI), b.ENBU.IE(0)))
		}
	}
	if len(bcs) == 0 {
		return u.announceMME()
	}
	req := gtpv2.New(gtpv2.ModifyBearerRequest, u.s11.remote, true)
	announced := u.announceS11
	if announced {
		req.Add(fteidFor(gtpv2.IfS11MME, u.s11.local, u.m.res.S11IP).IE(0))
		withULI = true
	}
	if withULI {
		tai, ecgi := u.tai, u.ecgi
		req.Add(gtpv2.ULI(&tai, &ecgi))
	}
	req.Add(bcs...)
	ctx, cancel := u.s11Context()
	defer cancel()
	rsp, err := u.m.s11Request(ctx, u.s11.sgw, req)
	if err != nil {
		return fmt.Errorf("modify bearer: %w", err)
	}
	if c := rsp.Find(gtpv2.IECause, 0).U8(); !gtpv2.Accepted(c) {
		return fmt.Errorf("modify bearer rejected (GTP cause %d)", c)
	}
	if announced {
		u.announceS11 = false
	}
	for _, bc := range gtpv2.FindAllIE(rsp.IEs, gtpv2.IEBearerContext, 0) {
		ch := bc.Children()
		if _, b := u.bearer(gtpv2.FindIE(ch, gtpv2.IEEBI, 0).U8()); b != nil {
			if f, err := gtpv2.ParseFTEID(gtpv2.FindIE(ch, gtpv2.IEFTEID, 0)); err == nil && f.TEID != 0 {
				b.SGWU = f
			}
		}
	}
	return nil
}

// removePDN forgets a PDN connection locally.
func (u *UE) removePDN(p *PDN) {
	if p.Emergency {
		u.reportEmergency(diameter.EventEmergencyRelease)
	}
	for i, x := range u.pdns {
		if x == p {
			u.pdns = append(u.pdns[:i], u.pdns[i+1:]...)
			break
		}
	}
	if len(u.pdns) == 0 {
		u.dropTunnel()
	}
}

// deleteSession sends DELETE SESSION REQUEST (when signal is true) and
// removes the PDN.
func (u *UE) deleteSession(p *PDN, signal bool) {
	if p.SCEF != nil {
		if signal {
			u.scefRelease(p)
		}
		u.removePDN(p)
		return
	}
	if signal {
		u.deleteSessionAtSGW(p, true)
	}
	u.removePDN(p)
}

func (u *UE) deleteAllSessions(signal bool) {
	if signal {
		u.deleteIndirectTunnels()
	}
	u.indirectFwd = false
	for _, p := range append([]*PDN(nil), u.pdns...) {
		u.deleteSession(p, signal)
	}
	u.dropTunnel()
}

// releaseAccessBearers removes the S1-U downlink path at the SGW.
func (u *UE) releaseAccessBearers() {
	if u.s11 == nil {
		return
	}
	req := gtpv2.New(gtpv2.ReleaseAccessBearersRequest, u.s11.remote, true, gtpv2.U8IE(gtpv2.IENodeType, 0, 0))
	ctx, cancel := u.s11Context()
	defer cancel()
	if rsp, err := u.m.s11Request(ctx, u.s11.sgw, req); err != nil {
		u.m.log.Warn("release access bearers failed", "imsi", u.IMSI, "err", err)
	} else if c := rsp.Find(gtpv2.IECause, 0).U8(); !gtpv2.Accepted(c) {
		u.m.log.Warn("release access bearers rejected", "imsi", u.IMSI, "cause", c)
	}
	for _, b := range u.allBearers() {
		b.ENBU = nil
	}
}

// ---- E-RAB helpers ----

type bearerSetup struct {
	b   *Bearer
	msg *nas.Message
}

// setupBearers performs E-RAB SETUP for new bearers, each carrying its NAS
// ESM request, and returns which bearers the eNB and the UE accepted.
func (u *UE) setupBearers(items []bearerSetup, acc, rej uint8) (map[uint8]bool, error) {
	if u.s1 == nil {
		return nil, errNoS1
	}
	var erabs []s1ap.ERAB
	pending := map[uint8]*nas.Message{}
	for _, it := range items {
		pdu, err := u.seal(it.msg)
		if err != nil {
			return nil, err
		}
		erabs = append(erabs, u.erab(it.b, pdu))
		pending[it.b.EBI] = it.msg
	}
	dl, ul := u.ueAMBR()
	if err := u.sendS1(s1ap.ERABSetupRequest(u.s1.mmeID, u.s1.enbID, dl, ul, erabs)); err != nil {
		return nil, err
	}
	nasOK := map[uint8]bool{}
	s1OK := map[uint8]bool{}
	s1Done := false
	matchS1 := u.matchS1(s1ap.Successful, s1ap.ProcERABSetup)
	matchNAS := u.matchNAS(acc, rej)
	match := func(ev event) bool {
		if matchS1(ev) {
			return true
		}
		if matchNAS(ev) {
			_, ok := pending[ev.(*evNAS).msg.EBI]
			return ok
		}
		return false
	}
	retries := 0
	for !s1Done || len(pending) > 0 {
		ev, err := u.await(sec2(u.m.cfg.NAS.T3485Sec), match)
		if err == errTimeout {
			if !s1Done {
				return nil, errors.New("no E-RAB SETUP RESPONSE")
			}
			if retries++; retries > 4 {
				break
			}
			for _, m := range pending {
				u.sendNAS(m)
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		switch x := ev.(type) {
		case *evS1:
			ok, _ := s1ap.DecERABList(x.pdu.Get(s1ap.IDERABSetupListBearerSURes), s1ap.KindSetupRes)
			u.applySetupResults(ok)
			for _, r := range ok {
				s1OK[r.ID] = true
			}
			failed, _ := s1ap.DecERABList(x.pdu.Get(s1ap.IDERABFailedToSetupListBearerSURes), s1ap.KindWithCause)
			for _, f := range failed {
				delete(pending, f.ID)
				u.m.log.Info("eNB failed to set up E-RAB", "imsi", u.IMSI, "ebi", f.ID, "cause", f.Cause.String())
			}
			s1Done = true
		case *evNAS:
			nasOK[x.msg.EBI] = x.msg.Type == acc
			delete(pending, x.msg.EBI)
		}
	}
	out := map[uint8]bool{}
	for _, it := range items {
		out[it.b.EBI] = nasOK[it.b.EBI] && s1OK[it.b.EBI]
	}
	return out, nil
}

// releaseBearers sends E-RAB RELEASE COMMAND (first NAS message attached,
// further ones via DOWNLINK NAS TRANSPORT) and waits for the replies.
func (u *UE) releaseBearers(ebis []uint8, msgs []*nas.Message, c s1ap.Cause) {
	if u.s1 == nil || len(ebis) == 0 {
		return
	}
	erabs := make([]s1ap.ERAB, len(ebis))
	for i, e := range ebis {
		erabs[i] = s1ap.ERAB{ID: e, Cause: c}
	}
	var first []byte
	pending := map[uint8]bool{}
	for i, m := range msgs {
		pending[m.EBI] = true
		if i == 0 {
			first, _ = u.seal(m)
		}
	}
	if err := u.sendS1(s1ap.ERABReleaseCommand(u.s1.mmeID, u.s1.enbID, 0, 0, erabs, first)); err != nil {
		return
	}
	for _, m := range msgs[min(1, len(msgs)):] {
		u.sendNAS(m)
	}
	matchS1 := u.matchS1(s1ap.Successful, s1ap.ProcERABRelease)
	matchNAS := u.matchNAS(nas.DeactBearerAcc)
	s1Done := false
	for !s1Done || len(pending) > 0 {
		ev, err := u.await(sec2(max(u.m.cfg.NAS.T3485Sec, 4)), func(ev event) bool {
			return matchS1(ev) || (matchNAS(ev) && pending[ev.(*evNAS).msg.EBI])
		})
		if err != nil {
			return
		}
		switch x := ev.(type) {
		case *evS1:
			s1Done = true
		case *evNAS:
			delete(pending, x.msg.EBI)
		}
	}
}

// ---- S11 requests from the SGW ----

func (u *UE) onS11(e *evS11) {
	if gtpv2.IsS10(e.msg.Type) {
		u.onS10(e)
		return
	}
	if u.transferred() {
		// Moving to another MME: the SGW retries there (TS 23.401 5.3.3.1).
		if rt := responseType(e.msg.Type); rt != 0 {
			u.m.replyS11(e.peer, e.msg, gtpv2.New(rt, u.remoteTEID(), true, gtpv2.Cause(gtpv2.CauseTemporarilyRejectedHO)))
		}
		return
	}
	switch e.msg.Type {
	case gtpv2.DownlinkDataNotification:
		u.onDDN(e)
	case gtpv2.CreateBearerRequest:
		u.onCreateBearer(e)
	case gtpv2.UpdateBearerRequest:
		u.onUpdateBearer(e)
	case gtpv2.DeleteBearerRequest:
		u.onDeleteBearer(e)
	default:
		u.m.log.Info("unhandled S11 request", "imsi", u.IMSI, "msg", gtpv2.MsgName(e.msg.Type))
	}
}

func (u *UE) onDDN(e *evS11) {
	m := u.m
	ack := func(c uint8) {
		m.replyS11(e.peer, e.msg, gtpv2.New(gtpv2.DownlinkDataNotificationAck, u.remoteTEID(), true, gtpv2.Cause(c), gtpv2.IMSI(u.IMSI)))
	}
	switch {
	case u.s11 == nil:
		ack(gtpv2.CauseContextNotFound)
	case u.ecm == ecmConnected:
		ack(gtpv2.CauseAccepted)
	case u.emm != emmRegistered:
		ack(gtpv2.CauseUnableToPageUE)
	case u.inPSM():
		// Power saving mode: the UE is unreachable until it next connects.
		ack(gtpv2.CauseUnableToPageUE)
		m.met.causes.With("ddn", "ue-in-psm").Inc()
	default:
		ack(gtpv2.CauseAccepted)
		if u.paging == nil {
			u.startPaging("downlink data", e)
		}
	}
}

// waitForConnection defers a network-initiated request until the idle UE
// has been paged and reconnected. It reports whether the caller may proceed.
func (u *UE) waitForConnection(e *evS11) bool {
	if u.ecm == ecmConnected {
		return true
	}
	if u.emm != emmRegistered {
		u.m.replyS11(e.peer, e.msg, gtpv2.New(responseType(e.msg.Type), u.remoteTEID(), true, gtpv2.Cause(gtpv2.CauseUnableToPageUE)))
		return false
	}
	u.waitingConn = append(u.waitingConn, e)
	if u.paging == nil {
		u.startPaging(gtpv2.MsgName(e.msg.Type), nil)
	}
	return false
}

func epsQoS(q gtpv2.BearerQoS) nas.EPSQoS {
	return nas.EPSQoS{QCI: q.QCI, MBRUL: q.MBRUL, MBRDL: q.MBRDL, GBRUL: q.GBRUL, GBRDL: q.GBRDL}
}

// onCreateBearer activates dedicated bearers (e.g. VoLTE QCI 1/2) requested
// by the PGW/PCRF (TS 23.401 5.4.1).
func (u *UE) onCreateBearer(e *evS11) {
	req := e.msg
	reply := func(c uint8, bcs ...*gtpv2.IE) {
		tai, ecgi := u.tai, u.ecgi
		rsp := gtpv2.New(gtpv2.CreateBearerResponse, u.remoteTEID(), true, gtpv2.Cause(c))
		rsp.Add(bcs...).Add(gtpv2.ULI(&tai, &ecgi), u.timeZoneIE())
		u.m.replyS11(e.peer, req, rsp)
	}
	pdn := u.pdnByEBI(req.Find(gtpv2.IEEBI, 0).U8())
	if pdn == nil {
		reply(gtpv2.CauseContextNotFound)
		return
	}
	if !u.waitForConnection(e) {
		return
	}
	u.procedure = "dedicated-bearer-activation"
	pti := req.Find(gtpv2.IEPTI, 0).U8()
	var items []bearerSetup
	var bad []*gtpv2.IE
	for _, bc := range gtpv2.FindAllIE(req.IEs, gtpv2.IEBearerContext, 0) {
		ch := bc.Children()
		sgwU, err1 := gtpv2.ParseFTEID(gtpv2.FindIE(ch, gtpv2.IEFTEID, 0))
		q, err2 := gtpv2.ParseBearerQoS(gtpv2.FindIE(ch, gtpv2.IEBearerQoS, 0))
		tft := gtpv2.FindIE(ch, gtpv2.IEBearerTFT, 0)
		ebi := u.freeEBI()
		if err1 != nil || err2 != nil || tft == nil || ebi == 0 {
			bad = append(bad, gtpv2.Grouped(gtpv2.IEBearerContext, 0, gtpv2.EBI(0, 0), gtpv2.Cause(gtpv2.CauseMandatoryIEIncorrect)))
			continue
		}
		if u.m.cfg.NAS.IMSIPv6PolicyFile != "" && !allowsVoiceBearer(pdn, q.QCI) {
			bad = append(bad, gtpv2.Grouped(gtpv2.IEBearerContext, 0, gtpv2.EBI(0, 0), gtpv2.Cause(gtpv2.CauseRequestRejected)))
			continue
		}
		pgwU, _ := gtpv2.ParseFTEID(gtpv2.FindIE(ch, gtpv2.IEFTEID, 1))
		b := &Bearer{EBI: ebi, QoS: q, SGWU: sgwU, PGWU: pgwU, TFT: tft.Data, ChargingID: gtpv2.FindIE(ch, gtpv2.IEChargingID, 0).U32()}
		pdn.Bearers[ebi] = b
		msg := nas.NewESM(nas.ActDedicatedBearerReq, ebi, pti).SetU8(nas.FLinkedEBI, pdn.EBI).SetU8(nas.FSpare, 0).
			Set(nas.FEPSQoS, nas.EncodeEPSQoS(epsQoS(q))).Set(nas.FTFT, tft.Data)
		if p := gtpv2.FindIE(ch, gtpv2.IEPCO, 0); p != nil {
			msg.Set(nas.FPCO, p.Data)
		}
		items = append(items, bearerSetup{b: b, msg: msg})
	}
	if len(items) == 0 {
		reply(gtpv2.CauseMandatoryIEIncorrect, bad...)
		return
	}
	res, err := u.setupBearers(items, nas.ActDedicatedBearerAcc, nas.ActDedicatedBearerRej)
	bcs := bad
	accepted := 0
	for _, it := range items {
		if err == nil && res[it.b.EBI] && it.b.ENBU != nil {
			accepted++
			bcs = append(bcs, gtpv2.Grouped(gtpv2.IEBearerContext, 0, gtpv2.EBI(0, it.b.EBI), gtpv2.Cause(gtpv2.CauseAccepted),
				it.b.ENBU.IE(0), it.b.SGWU.IE(1)))
		} else {
			delete(pdn.Bearers, it.b.EBI)
			bcs = append(bcs, gtpv2.Grouped(gtpv2.IEBearerContext, 0, gtpv2.EBI(0, it.b.EBI), gtpv2.Cause(gtpv2.CauseUERefuses)))
		}
	}
	switch {
	case accepted == len(items) && len(bad) == 0:
		reply(gtpv2.CauseAccepted, bcs...)
		u.m.event(u.IMSI, "dedicated-bearer", "success", fmt.Sprintf("%d bearer(s) on %s", accepted, pdn.APN))
	case accepted > 0:
		reply(gtpv2.CauseAcceptedPartially, bcs...)
		u.m.event(u.IMSI, "dedicated-bearer", "partial", pdn.APN)
	default:
		reply(gtpv2.CauseUERefuses, bcs...)
		detail := "UE or eNB refused"
		if err != nil {
			detail = err.Error()
		}
		u.m.event(u.IMSI, "dedicated-bearer", "failure", detail)
	}
}

func (u *UE) onUpdateBearer(e *evS11) {
	req := e.msg
	if !u.waitForConnection(e) {
		return
	}
	u.procedure = "bearer-modification"
	pti := req.Find(gtpv2.IEPTI, 0).U8()
	ambr := req.Find(gtpv2.IEAMBR, 0)
	var msgs []*nas.Message
	var erabs []s1ap.ERAB
	var bcs []*gtpv2.IE
	pending := map[uint8]bool{}
	for _, bc := range gtpv2.FindAllIE(req.IEs, gtpv2.IEBearerContext, 0) {
		ch := bc.Children()
		ebi := gtpv2.FindIE(ch, gtpv2.IEEBI, 0).U8()
		pdn, b := u.bearer(ebi)
		if b == nil {
			bcs = append(bcs, gtpv2.Grouped(gtpv2.IEBearerContext, 0, gtpv2.EBI(0, ebi), gtpv2.Cause(gtpv2.CauseContextNotFound)))
			continue
		}
		msg := nas.NewESM(nas.ModifyBearerReq, ebi, pti)
		qosChanged := false
		if q, err := gtpv2.ParseBearerQoS(gtpv2.FindIE(ch, gtpv2.IEBearerQoS, 0)); err == nil {
			if u.m.cfg.NAS.IMSIPv6PolicyFile != "" && !allowsVoiceBearer(pdn, q.QCI) {
				bcs = append(bcs, gtpv2.Grouped(gtpv2.IEBearerContext, 0, gtpv2.EBI(0, ebi), gtpv2.Cause(gtpv2.CauseRequestRejected)))
				continue
			}
			b.QoS, qosChanged = q, true
			msg.Set(nas.FNewEPSQoS, nas.EncodeEPSQoS(epsQoS(q)))
		}
		if t := gtpv2.FindIE(ch, gtpv2.IEBearerTFT, 0); t != nil {
			b.TFT = t.Data
			msg.Set(nas.FTFT, t.Data)
		}
		if ambr != nil && ebi == pdn.EBI {
			pdn.AMBRUL, pdn.AMBRDL = gtpv2.ParseAMBR(ambr)
			msg.Set(nas.FAPNAMBR, nas.EncodeAPNAMBR(uint64(pdn.AMBRDL), uint64(pdn.AMBRUL)))
		}
		if p := gtpv2.FindIE(ch, gtpv2.IEPCO, 0); p != nil {
			msg.Set(nas.FPCO, p.Data)
		}
		pending[ebi] = true
		if qosChanged {
			pdu, _ := u.seal(msg)
			erabs = append(erabs, s1ap.ERAB{ID: ebi, QoS: s1QoS(b.QoS), NAS: pdu})
		} else {
			msgs = append(msgs, msg)
		}
	}
	if len(erabs) > 0 {
		u.sendS1(s1ap.ERABModifyRequest(u.s1.mmeID, u.s1.enbID, 0, 0, erabs))
	}
	for _, m := range msgs {
		u.sendNAS(m)
	}
	results := map[uint8]bool{}
	matchNAS := u.matchNAS(nas.ModifyBearerAcc, nas.ModifyBearerRej)
	matchS1 := u.matchS1(s1ap.Successful, s1ap.ProcERABModify)
	s1Done := len(erabs) == 0
	for len(pending) > 0 || !s1Done {
		ev, err := u.await(sec2(u.m.cfg.NAS.T3485Sec*2), func(ev event) bool {
			return matchS1(ev) || (matchNAS(ev) && pending[ev.(*evNAS).msg.EBI])
		})
		if err != nil {
			break
		}
		switch x := ev.(type) {
		case *evS1:
			s1Done = true
		case *evNAS:
			results[x.msg.EBI] = x.msg.Type == nas.ModifyBearerAcc
			delete(pending, x.msg.EBI)
		}
	}
	cause := gtpv2.CauseAccepted
	for ebi, ok := range results {
		c := gtpv2.CauseAccepted
		if !ok {
			c, cause = gtpv2.CauseUERefuses, gtpv2.CauseAcceptedPartially
		}
		bcs = append(bcs, gtpv2.Grouped(gtpv2.IEBearerContext, 0, gtpv2.EBI(0, ebi), gtpv2.Cause(c)))
	}
	for ebi := range pending {
		cause = gtpv2.CauseAcceptedPartially
		bcs = append(bcs, gtpv2.Grouped(gtpv2.IEBearerContext, 0, gtpv2.EBI(0, ebi), gtpv2.Cause(gtpv2.CauseUENotResponding)))
	}
	if len(results) == 0 {
		cause = gtpv2.CauseUENotResponding
	}
	tai, ecgi := u.tai, u.ecgi
	u.m.replyS11(e.peer, req, gtpv2.New(gtpv2.UpdateBearerResponse, u.remoteTEID(), true, gtpv2.Cause(cause)).
		Add(bcs...).Add(gtpv2.ULI(&tai, &ecgi), u.timeZoneIE()))
}

func (u *UE) onDeleteBearer(e *evS11) {
	req := e.msg
	esmCause := nas.ESMRegularDeactivation
	if req.Find(gtpv2.IECause, 0).U8() == 8 {
		if u.m.cfg.Gateways.ConfirmPDNReactivation {
			u.confirmPDNReactivation(e)
			return
		}
		esmCause = nas.ESMReactivationRequested
	}
	pti := req.Find(gtpv2.IEPTI, 0).U8()
	reply := func(c uint8, ies ...*gtpv2.IE) {
		u.m.replyS11(e.peer, req, gtpv2.New(gtpv2.DeleteBearerResponse, u.remoteTEID(), true, gtpv2.Cause(c)).Add(ies...))
	}
	if lbi := req.Find(gtpv2.IEEBI, 0); lbi != nil {
		pdn := u.pdnByEBI(lbi.U8())
		if pdn == nil {
			reply(gtpv2.CauseContextNotFound)
			return
		}
		u.procedure = "pdn-deactivation"
		if u.s1 != nil {
			var ebis []uint8
			for _, b := range sortedBearers(pdn) {
				ebis = append(ebis, b.EBI)
			}
			msg := nas.NewESM(nas.DeactBearerReq, pdn.EBI, pti).SetU8(nas.FESMCause, esmCause)
			u.releaseBearers(ebis, []*nas.Message{msg}, causeNASNormal)
		}
		u.removePDN(pdn)
		reply(gtpv2.CauseAccepted, gtpv2.EBI(0, pdn.EBI))
		u.m.event(u.IMSI, "pdn-deactivation", "success", pdn.APN+" (network initiated)")
		if len(u.pdns) == 0 {
			if u.s1 != nil {
				u.networkDetach(true, 0, "last PDN connection removed by the network")
			} else {
				u.implicitDetach("last PDN connection removed by the network")
			}
		}
		return
	}
	u.procedure = "dedicated-bearer-deactivation"
	var ebis []uint8
	var msgs []*nas.Message
	var bcs []*gtpv2.IE
	for _, ie := range gtpv2.FindAllIE(req.IEs, gtpv2.IEEBI, 1) {
		ebi := ie.U8()
		pdn, b := u.bearer(ebi)
		if b == nil || ebi == pdn.EBI {
			bcs = append(bcs, gtpv2.Grouped(gtpv2.IEBearerContext, 0, gtpv2.EBI(0, ebi), gtpv2.Cause(gtpv2.CauseContextNotFound)))
			continue
		}
		ebis = append(ebis, ebi)
		msgs = append(msgs, nas.NewESM(nas.DeactBearerReq, ebi, pti).SetU8(nas.FESMCause, esmCause))
		bcs = append(bcs, gtpv2.Grouped(gtpv2.IEBearerContext, 0, gtpv2.EBI(0, ebi), gtpv2.Cause(gtpv2.CauseAccepted)))
	}
	if u.s1 != nil {
		u.releaseBearers(ebis, msgs, causeNASNormal)
	}
	for _, ebi := range ebis {
		if pdn, _ := u.bearer(ebi); pdn != nil {
			delete(pdn.Bearers, ebi)
		}
	}
	reply(gtpv2.CauseAccepted, bcs...)
	if len(ebis) > 0 {
		u.m.event(u.IMSI, "dedicated-bearer-deactivation", "success", fmt.Sprint(ebis))
	}
}

// onGatewayFailure applies restoration after an SGW/PGW failure or restart.
func (u *UE) onGatewayFailure(e *evGatewayFailure) {
	if u.transferred() {
		return // the sessions now belong to the MME/AMF the UE moved to
	}
	sgwFailed := !e.pgwOnly && u.s11 != nil && u.s11.sgw.IP.Equal(e.peer)
	var lost []*PDN
	for _, p := range u.pdns {
		if sgwFailed || (p.pgwAddr != nil && p.pgwAddr.Equal(e.peer)) {
			lost = append(lost, p)
		}
	}
	if len(lost) == 0 {
		return
	}
	u.m.log.Warn("restoration: PDN connections lost with gateway", "imsi", u.IMSI, "gateway", u.m.gatewayName(e.peer), "pdns", len(lost))
	for _, p := range lost {
		u.deleteSession(p, !sgwFailed)
	}
	if sgwFailed {
		u.dropTunnel()
	}
	if len(u.pdns) > 0 {
		return
	}
	if u.m.cfg.Gateways.Restoration == "reattach" && u.s1 != nil {
		u.networkDetach(true, 0, "gateway failure: re-attach via a healthy gateway")
		return
	}
	u.implicitDetach("gateway failure")
}

// ---- UE-requested ESM procedures ----

func (u *UE) onESM(e *evNAS) {
	msg := e.msg
	switch msg.Type {
	case nas.PDNConnectivityReq:
		u.pdnConnectivity(msg)
	case nas.PDNDisconnectReq:
		u.pdnDisconnect(msg)
	case nas.BearerResAllocReq:
		u.sendNAS(nas.NewESM(nas.BearerResAllocRej, 0, msg.PTI).SetU8(nas.FESMCause, nas.ESMServiceOptionNotSupported))
	case nas.BearerResModReq:
		u.sendNAS(nas.NewESM(nas.BearerResModRej, 0, msg.PTI).SetU8(nas.FESMCause, nas.ESMServiceOptionNotSupported))
	case nas.ESMDataTransport:
		u.cpUplink(msg)
	case nas.ESMStatus:
		c, _ := msg.U8(nas.FESMCause)
		u.m.log.Info("ESM status from UE", "imsi", u.IMSI, "ebi", msg.EBI, "cause", c)
	default:
		u.m.log.Debug("unsolicited ESM message", "imsi", u.IMSI, "msg", msg.Name())
	}
}

func (u *UE) pdnConnectivity(req *nas.Message) {
	u.procedure = "pdn-connectivity"
	reject := func(cause uint8, detail string, err error) {
		u.sendNAS(u.withAPNBackoff(nas.NewESM(nas.PDNConnectivityRej, 0, req.PTI).SetU8(nas.FESMCause, cause), err))
		u.m.event(u.IMSI, "pdn-connectivity", "reject", fmt.Sprintf("#%d %s", cause, detail))
	}
	if u.emm != emmRegistered {
		reject(nas.ESMRejectedUnspecified, "not registered", nil)
		return
	}
	rt, _ := req.U8(nas.FRequestType)
	pt, _ := req.U8(nas.FPDNType)
	apn := nas.DecodeAPN(req.Get(nas.FAPN))
	pdn, neg, err := u.createPDN(apn, pt, req.Get(nas.FPCO), rt == 4)
	if err != nil {
		var pe *procErr
		cause := nas.ESMNetworkFailure
		if errors.As(err, &pe) && pe.esm != 0 {
			cause = pe.esm
		}
		reject(cause, err.Error(), err)
		return
	}
	act := u.activateDefaultReq(pdn, req.PTI, neg, req.Get(nas.FPCO))
	b := pdn.Bearers[pdn.EBI]
	res, err := u.setupBearers([]bearerSetup{{b: b, msg: act}}, nas.ActDefaultBearerAcc, nas.ActDefaultBearerRej)
	if err != nil || !res[pdn.EBI] {
		u.deleteSession(pdn, true)
		detail := "rejected by UE or eNB"
		if err != nil {
			detail = err.Error()
		}
		u.m.event(u.IMSI, "pdn-connectivity", "failure", detail)
		return
	}
	if err := u.modifyBearers([]*Bearer{b}, false); err != nil {
		u.m.log.Warn("modify bearer after PDN connectivity failed", "imsi", u.IMSI, "err", err)
	}
	u.m.event(u.IMSI, "pdn-connectivity", "success", fmt.Sprintf("%s %s %v", pdn.APN, pdnTypeName(pdn.Type), pdn.IPv4))
}

func (u *UE) pdnDisconnect(req *nas.Message) {
	u.procedure = "pdn-disconnect"
	lbi, _ := req.U8(nas.FLinkedEBI)
	reject := func(c uint8) {
		u.sendNAS(nas.NewESM(nas.PDNDisconnectRej, 0, req.PTI).SetU8(nas.FESMCause, c))
	}
	pdn := u.pdnByEBI(lbi)
	if pdn == nil {
		reject(nas.ESMInvalidEBI)
		return
	}
	if len(u.pdns) == 1 {
		reject(nas.ESMLastPDNDisconnectNotAllowed)
		return
	}
	var ebis []uint8
	for _, b := range sortedBearers(pdn) {
		ebis = append(ebis, b.EBI)
	}
	u.deleteSession(pdn, true)
	msg := nas.NewESM(nas.DeactBearerReq, pdn.EBI, req.PTI).SetU8(nas.FESMCause, nas.ESMRegularDeactivation)
	u.releaseBearers(ebis, []*nas.Message{msg}, causeNASNormal)
	u.m.event(u.IMSI, "pdn-disconnect", "success", pdn.APN)
}
