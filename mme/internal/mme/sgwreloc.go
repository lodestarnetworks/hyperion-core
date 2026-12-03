package mme

// SGW relocation: moving a UE's PDN connections to another SGW while the
// PGW anchors (and IP addresses) stay put - TAU or handover with SGW change
// (TS 23.401 5.3.3.1, 5.5.1.2.2) and 5GS to EPS mobility where the UE had no
// SGW at all (TS 23.502 4.11.1.2.2, 4.11.1.3.3).

import (
	"errors"
	"fmt"
	"net"

	"lodestarnetworks.co.uk/mme/internal/gtpv2"
)

// relocateSGW selects an SGW for the current tracking area and re-creates
// every PDN connection there with the existing PGW F-TEIDs and addresses.
func (u *UE) relocateSGW() error {
	if len(u.pdns) == 0 {
		return nil
	}
	sgws := u.m.selectSGWs(u.op, u.tai)
	if len(sgws) == 0 {
		return fmt.Errorf("no SGW configured for operator %s TAC %d", u.op.name(), u.tai.TAC)
	}
	var lastErr error = errors.New("no SGW answered")
	for _, g := range sgws {
		u.dropTunnel()
		u.s11 = &tunnel{sgw: &net.UDPAddr{IP: g.IP(), Port: 2123}, name: g.Name, local: u.m.allocTEID()}
		u.m.ues.setTEID(u, u.s11.local)
		ok := true
		for i, p := range u.pdns {
			if err := u.recreateSession(p, i == 0); err != nil {
				lastErr, ok = err, false
				break
			}
		}
		if ok {
			u.announceS11 = false
			u.m.log.Info("sessions relocated to SGW", "imsi", u.IMSI, "sgw", g.Name, "pdns", len(u.pdns))
			u.m.event(u.IMSI, "sgw-relocation", "success", g.Name)
			return nil
		}
		if !errors.Is(lastErr, gtpv2.ErrTimeout) {
			break
		}
		u.m.log.Warn("SGW not responding during relocation; trying the next", "sgw", g.Name, "imsi", u.IMSI)
	}
	u.dropTunnel()
	u.m.event(u.IMSI, "sgw-relocation", "failure", lastErr.Error())
	return lastErr
}

// recreateSession sends CREATE SESSION REQUEST for an existing PDN
// connection: the PGW S5/S8-C and S5/S8-U F-TEIDs and the PDN address are
// kept, so the new SGW joins the existing PGW session.
func (u *UE) recreateSession(p *PDN, first bool) error {
	m, t := u.m, u.s11
	tai, ecgi := u.tai, u.ecgi
	o1, o2 := byte(0), byte(gtpv2.IndMSV)
	if p.Type == gtpv2.PDNIPv4v6 {
		o1 |= gtpv2.IndDAF
	}
	paa := gtpv2.PAA{Type: p.Type, IPv4: p.IPv4, IPv6: p.IPv6, PrefixLen: p.Prefix}
	pgwc := p.PGWC
	pgwc.Interface = gtpv2.IfS5S8PGWC
	req := gtpv2.New(gtpv2.CreateSessionRequest, t.remote, true, gtpv2.IMSI(u.IMSI))
	if u.MSISDN != "" {
		req.Add(gtpv2.MSISDN(u.MSISDN))
	}
	if u.IMEISV != "" {
		req.Add(gtpv2.MEI(u.IMEISV))
	}
	req.Add(gtpv2.ULI(&tai, &ecgi),
		gtpv2.ServingNetwork(tai.PLMN), gtpv2.U8IE(gtpv2.IERATType, 0, gtpv2.RATTypeEUTRAN), u.csrIndication(o1, o2),
		fteidFor(gtpv2.IfS11MME, t.local, m.res.S11IP).IE(0), pgwc.IE(1), u.apnIE(p.APN),
		gtpv2.U8IE(gtpv2.IESelectionMode, 0, 0), gtpv2.U8IE(gtpv2.IEPDNType, 0, p.Type), paa.IE(),
		gtpv2.U8IE(gtpv2.IEAPNRestriction, 0, 0), gtpv2.AMBR(p.AMBRUL, p.AMBRDL))
	for _, b := range sortedBearers(p) {
		ch := []*gtpv2.IE{gtpv2.EBI(0, b.EBI)}
		if len(b.TFT) > 0 {
			ch = append(ch, gtpv2.Raw(gtpv2.IEBearerTFT, 0, b.TFT))
		}
		if b.PGWU.TEID != 0 {
			f := b.PGWU
			f.Interface = gtpv2.IfS5S8PGWU
			ch = append(ch, f.IE(3))
		}
		ch = append(ch, b.QoS.IE())
		req.Add(gtpv2.Grouped(gtpv2.IEBearerContext, 0, ch...))
	}
	if first {
		req.Add(gtpv2.Recovery(m.restart))
	}
	req.Add(u.timeZoneIE())
	ctx, cancel := u.s11Context()
	defer cancel()
	rsp, err := m.s11Request(ctx, t.sgw, req)
	if err != nil {
		return err
	}
	if c := rsp.Find(gtpv2.IECause, 0).U8(); !gtpv2.Accepted(c) {
		return fmt.Errorf("create session (relocation) rejected, GTP cause %d", c)
	}
	sgwC, err := gtpv2.ParseFTEID(rsp.Find(gtpv2.IEFTEID, 0))
	if err != nil {
		return errors.New("create session response without SGW S11 F-TEID")
	}
	t.remote = sgwC.TEID
	for _, bc := range rsp.FindAll(gtpv2.IEBearerContext, 0) {
		ch := bc.Children()
		ebi := gtpv2.FindIE(ch, gtpv2.IEEBI, 0)
		if ebi == nil {
			continue
		}
		b := p.Bearers[ebi.U8()]
		if b == nil {
			continue
		}
		if c := gtpv2.FindIE(ch, gtpv2.IECause, 0); c != nil && !gtpv2.Accepted(c.U8()) {
			delete(p.Bearers, b.EBI)
			continue
		}
		if f, err := gtpv2.ParseFTEID(gtpv2.FindIE(ch, gtpv2.IEFTEID, 0)); err == nil {
			b.SGWU = f
		}
	}
	if p.Bearers[p.EBI] == nil {
		return errors.New("default bearer not created at the new SGW")
	}
	return nil
}

// deleteSessionAtSGW sends DELETE SESSION REQUEST for a PDN connection.
// With forward unset the SGW releases only its own resources and keeps the
// PGW session (operation indication not set), as after an SGW change.
func (u *UE) deleteSessionAtSGW(p *PDN, forward bool) {
	if u.s11 == nil {
		return
	}
	tai, ecgi := u.tai, u.ecgi
	req := gtpv2.New(gtpv2.DeleteSessionRequest, u.s11.remote, true, gtpv2.EBI(0, p.EBI), gtpv2.ULI(&tai, &ecgi))
	if forward {
		req.Add(gtpv2.Indication(gtpv2.IndOI))
	}
	ctx, cancel := u.s11Context()
	rsp, err := u.m.s11Request(ctx, u.s11.sgw, req)
	cancel()
	switch {
	case err != nil:
		u.m.log.Warn("delete session failed", "imsi", u.IMSI, "apn", p.APN, "err", err)
	case !gtpv2.Accepted(rsp.Find(gtpv2.IECause, 0).U8()) && rsp.Find(gtpv2.IECause, 0).U8() != gtpv2.CauseContextNotFound:
		u.m.log.Warn("delete session rejected", "imsi", u.IMSI, "cause", rsp.Find(gtpv2.IECause, 0).U8())
	}
}
