package mme

// Indirect data forwarding for S1 handover (TS 23.401 5.5.1.2.2 steps 7
// and 19): when the source eNB has no direct path to the target, downlink
// packets in flight are tunnelled source eNB -> SGW -> target eNB through
// temporary forwarding tunnels at the SGW.

import (
	"errors"
	"fmt"
	"time"

	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
)

// indirectHoldTime is how long forwarding tunnels are kept after the
// handover completes, so buffered packets can drain.
const indirectHoldTime = 2 * time.Second

// createIndirectTunnels asks the SGW for DL forwarding tunnels towards the
// given addresses and returns the SGW-side endpoints to give the sender.
func (u *UE) createIndirectTunnels(targets []s1ap.ERAB) ([]s1ap.ERAB, error) {
	if u.s11 == nil {
		return nil, errors.New("no SGW session")
	}
	req := gtpv2.New(gtpv2.CreateIndirectFwdTunnelRequest, u.s11.remote, true, gtpv2.IMSI(u.IMSI))
	n := 0
	for _, t := range targets {
		if t.DLAddr == nil {
			continue
		}
		req.Add(gtpv2.Grouped(gtpv2.IEBearerContext, 0, gtpv2.EBI(0, t.ID),
			fteidFor(gtpv2.IfENBDLForwarding, t.DLTEID, ident.IPFromBytes(t.DLAddr)).IE(0)))
		n++
	}
	if n == 0 {
		return nil, nil
	}
	ctx, cancel := u.s11Context()
	defer cancel()
	rsp, err := u.m.s11Request(ctx, u.s11.sgw, req)
	if err != nil {
		return nil, err
	}
	if c := rsp.Find(gtpv2.IECause, 0).U8(); !gtpv2.Accepted(c) {
		return nil, fmt.Errorf("create indirect data forwarding tunnel rejected, GTP cause %d", c)
	}
	var out []s1ap.ERAB
	for _, bc := range rsp.FindAll(gtpv2.IEBearerContext, 0) {
		ch := bc.Children()
		ebi := gtpv2.FindIE(ch, gtpv2.IEEBI, 0)
		if ebi == nil {
			continue
		}
		if c := gtpv2.FindIE(ch, gtpv2.IECause, 0); c != nil && !gtpv2.Accepted(c.U8()) {
			continue
		}
		f, err := gtpv2.ParseFTEID(gtpv2.FindIE(ch, gtpv2.IEFTEID, 0))
		if err != nil {
			continue
		}
		out = append(out, s1ap.ERAB{ID: ebi.U8(), DLAddr: ident.IPBytes(f.IP()), DLTEID: f.TEID})
	}
	u.indirectFwd = true
	return out, nil
}

// deleteIndirectTunnels removes the forwarding tunnels at the SGW.
func (u *UE) deleteIndirectTunnels() {
	if !u.indirectFwd || u.s11 == nil {
		u.indirectFwd = false
		return
	}
	u.indirectFwd = false
	ctx, cancel := u.s11Context()
	defer cancel()
	rsp, err := u.m.s11Request(ctx, u.s11.sgw, gtpv2.New(gtpv2.DeleteIndirectFwdTunnelRequest, u.s11.remote, true))
	if err != nil {
		u.m.log.Warn("delete indirect data forwarding tunnel failed", "imsi", u.IMSI, "err", err)
	} else if c := rsp.Find(gtpv2.IECause, 0).U8(); !gtpv2.Accepted(c) && c != gtpv2.CauseContextNotFound {
		u.m.log.Warn("delete indirect data forwarding tunnel rejected", "imsi", u.IMSI, "cause", c)
	}
}

// indirectFor sets up indirect forwarding for admitted E-RABs that offered
// forwarding addresses, logging (not failing the handover) on errors.
func (u *UE) indirectFor(admitted []s1ap.ERAB) []s1ap.ERAB {
	fwd, err := u.createIndirectTunnels(admitted)
	if err != nil {
		u.m.log.Warn("handover continues without data forwarding", "imsi", u.IMSI, "err", err)
		return nil
	}
	return fwd
}
