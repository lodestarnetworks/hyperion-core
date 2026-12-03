package mme

import (
	"fmt"
	"time"

	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
)

// onPathSwitch completes an X2 handover (TS 23.401 5.5.1.1.2): the target
// eNB takes over the UE-associated connection, the SGW is updated with the
// new downlink endpoints and a fresh {NH, NCC} is returned.
func (u *UE) onPathSwitch(e *evS1) {
	p := e.pdu
	tgt := e.enb
	enbID, _ := p.ENBUEID()
	src, _ := s1ap.DecMMEUEID(p.Get(s1ap.IDSourceMMEUES1APID))
	fail := func(c s1ap.Cause, why string) {
		tgt.send(s1ap.PathSwitchRequestFailure(src, enbID, c), true, src)
		u.m.event(u.IMSI, "x2-handover", "failure", why)
	}
	if u.s1 == nil || u.s1.mmeID != src || u.sec == nil || u.nh == nil {
		fail(s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNUnknownMMEUES1APID}, "no matching UE association")
		return
	}
	dl, err := s1ap.DecERABList(p.Get(s1ap.IDERABToBeSwitchedDLList), s1ap.KindSetupRes)
	if err != nil || len(dl) == 0 {
		fail(s1ap.Cause{Group: s1ap.CauseProtocol, Value: s1ap.ProtoSemanticError}, "no E-RABs to switch")
		return
	}
	if caps, err := s1ap.DecUESecCaps(p.Get(s1ap.IDUESecurityCapabilities)); err == nil && caps != u.s1SecCaps() {
		u.m.log.Warn("UE security capabilities in path switch differ from stored values", "imsi", u.IMSI)
	}
	old := u.s1
	if old.enb != tgt {
		old.enb.ues.Add(-1)
		tgt.ues.Add(1)
	}
	u.s1 = &s1conn{enb: tgt, enbID: enbID, mmeID: src}
	u.m.ues.bindMME(src, u, tgt) // the target eNodeB now owns the connection
	if t, ok := p.TAIIE(); ok {
		u.tai = t
	}
	if c, ok := p.ECGIIE(); ok {
		u.ecgi = c
	}
	switched := map[uint8]bool{}
	var bearers []*Bearer
	for _, r := range dl {
		if _, b := u.bearer(r.ID); b != nil {
			f := fteidFor(gtpv2.IfS1UeNB, r.TEID, ident.IPFromBytes(r.Addr))
			b.ENBU = &f
			switched[r.ID] = true
			bearers = append(bearers, b)
		}
	}
	for _, pdn := range append([]*PDN(nil), u.pdns...) {
		for ebi := range pdn.Bearers {
			if switched[ebi] {
				continue
			}
			if ebi == pdn.EBI {
				u.deleteSession(pdn, true)
				break
			}
			delete(pdn.Bearers, ebi)
		}
	}
	if err := u.modifyBearers(bearers, true); err != nil {
		u.s1 = old
		u.m.ues.bindMME(src, u, old.enb)
		fail(s1ap.Cause{Group: s1ap.CauseMisc, Value: s1ap.MiscUnspecified}, err.Error())
		return
	}
	ncc, nh := u.nextHop()
	tgt.send(s1ap.PathSwitchRequestAck(src, enbID, ncc, nh, nil, 0, 0), true, src)
	u.m.event(u.IMSI, "x2-handover", "success", fmt.Sprintf("from %s to %s", old.enb.label(), tgt.label()))
}

func (u *UE) matchS1ID(id uint32, typ s1ap.PDUType, codes ...uint8) func(event) bool {
	return func(ev event) bool {
		e, ok := ev.(*evS1)
		if !ok || e.pdu.Type != typ {
			return false
		}
		if m, _ := e.pdu.MMEUEID(); m != id {
			return false
		}
		for _, c := range codes {
			if e.pdu.Code == c {
				return true
			}
		}
		return false
	}
}

// onHandoverRequired runs an intra-MME S1 handover (TS 23.401 5.5.1.2.2)
// without SGW relocation, with direct data forwarding when available.
func (u *UE) onHandoverRequired(e *evS1) {
	p := e.pdu
	src := e.enb
	if u.s1 == nil || src != u.s1.enb || u.sec == nil {
		return
	}
	u.procedure = "s1-handover"
	srcMME, srcENB := u.s1.mmeID, u.s1.enbID
	fail := func(c s1ap.Cause, why string) {
		src.send(s1ap.HandoverPreparationFailure(srcMME, srcENB, c), true, srcMME)
		u.m.event(u.IMSI, "s1-handover", "failure", why)
	}
	switch t, _ := s1ap.DecHandoverType(p.Get(s1ap.IDHandoverType)); t {
	case s1ap.HOIntraLTE:
	case s1ap.HOEPSTo5GS:
		u.handoverTo5GS(e, fail)
		return
	default:
		fail(s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNHOTargetNotAllowed}, "handover to UTRAN/GERAN not supported")
		return
	}
	target, err := s1ap.DecTargetENB(p.Get(s1ap.IDTargetID))
	if err != nil {
		fail(s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNUnknownTargetID}, err.Error())
		return
	}
	tgt := u.m.findENB(target.ENB)
	if tgt == nil {
		if peer := u.m.peerForTA(target.TAI.PLMN, uint32(target.TAI.TAC), false); peer != nil {
			cause, _ := p.CauseIE()
			container, _ := s1ap.DecOctets(p.Get(s1ap.IDSourceToTargetTransparentContainer))
			u.procedure = "s1-handover-out"
			u.relocateOut(e, peer, targetIDForENB(target), s1ap.HOIntraLTE, cause, container,
				p.Has(s1ap.IDDirectForwardingPathAvailability))
			return
		}
		fail(s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNUnknownTargetID}, "target eNB "+target.ENB.String()+" not connected to this MME")
		return
	}
	cause, _ := p.CauseIE()
	container, _ := s1ap.DecOctets(p.Get(s1ap.IDSourceToTargetTransparentContainer))
	direct := p.Has(s1ap.IDDirectForwardingPathAvailability)
	newMME := u.m.allocMMEID()
	u.m.ues.bindMME(newMME, u, tgt)
	var erabs []s1ap.ERAB
	for _, b := range u.allBearers() {
		erabs = append(erabs, s1ap.ERAB{ID: b.EBI, Addr: ident.IPBytes(b.SGWU.IP()), TEID: b.SGWU.TEID, QoS: s1QoS(b.QoS)})
	}
	dl, ul := u.ueAMBR()
	ncc, nh := u.nextHop()
	plmn := target.TAI.PLMN
	tgt.send(s1ap.HandoverRequest(s1ap.HORequest{MMEUEID: newMME, HandoverType: 0, Cause: cause, AMBRDL: dl, AMBRUL: ul,
		ERABs: erabs, Container: container, SecCaps: u.s1SecCaps(), NCC: ncc, NH: nh, ServingPLMN: &plmn,
		NRSecCaps: u.nrSecCaps()}), true, newMME)

	ev, err := u.await(10*time.Second, func(ev event) bool {
		return u.matchS1ID(newMME, s1ap.Successful, s1ap.ProcHandoverResourceAllocation)(ev) ||
			u.matchS1ID(newMME, s1ap.Unsuccessful, s1ap.ProcHandoverResourceAllocation)(ev)
	})
	if err != nil || ev.(*evS1).pdu.Type == s1ap.Unsuccessful {
		u.m.ues.unbindMME(newMME, u)
		c := s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNTS1RelocPrepExpiry}
		why := "no response from target eNB"
		if err == nil {
			c, _ = ev.(*evS1).pdu.CauseIE()
			why = "target eNB rejected: " + c.String()
		}
		if err == nil || err == errTimeout {
			fail(c, why)
		}
		return
	}
	ack := ev.(*evS1).pdu
	tgtENB, _ := ack.ENBUEID()
	admitted, _ := s1ap.DecERABList(ack.Get(s1ap.IDERABAdmittedList), s1ap.KindAdmitted)
	t2s, _ := s1ap.DecOctets(ack.Get(s1ap.IDTargetToSourceTransparentContainer))
	admittedSet := map[uint8]s1ap.ERAB{}
	var fwd, rel []s1ap.ERAB
	for _, a := range admitted {
		admittedSet[a.ID] = a
		if direct && a.DLAddr != nil {
			fwd = append(fwd, s1ap.ERAB{ID: a.ID, DLAddr: a.DLAddr, DLTEID: a.DLTEID})
		}
	}
	if !direct {
		fwd = u.indirectFor(admitted)
	}
	for _, b := range u.allBearers() {
		if _, ok := admittedSet[b.EBI]; !ok {
			rel = append(rel, s1ap.ERAB{ID: b.EBI, Cause: s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNHOFailureInTarget}})
		}
	}
	src.send(s1ap.HandoverCommand(srcMME, srcENB, 0, fwd, rel, t2s), true, srcMME)

	deadline := time.Now().Add(10 * time.Second)
	for {
		ev, err := u.await(time.Until(deadline), func(ev event) bool {
			return u.matchS1ID(srcMME, s1ap.Initiating, s1ap.ProcENBStatusTransfer, s1ap.ProcHandoverCancel)(ev) ||
				u.matchS1ID(newMME, s1ap.Initiating, s1ap.ProcHandoverNotification)(ev)
		})
		if err != nil {
			if err == errTimeout {
				enb := tgtENB
				tgt.send(s1ap.UEContextReleaseCommand(newMME, &enb, s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNTS1RelocOverallExpiry}), true, newMME)
			}
			u.deleteIndirectTunnels()
			u.m.ues.unbindMME(newMME, u)
			u.m.event(u.IMSI, "s1-handover", "failure", "handover execution timed out")
			return
		}
		x := ev.(*evS1).pdu
		switch x.Code {
		case s1ap.ProcENBStatusTransfer:
			tgt.send(s1ap.MMEStatusTransfer(newMME, tgtENB, x.Get(s1ap.IDENBStatusTransferTransparentContainer)), true, newMME)
		case s1ap.ProcHandoverCancel:
			src.send(s1ap.HandoverCancelAck(srcMME, srcENB), true, srcMME)
			enb := tgtENB
			tgt.send(s1ap.UEContextReleaseCommand(newMME, &enb, s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNHandoverCancelled}), true, newMME)
			u.deleteIndirectTunnels()
			u.m.ues.unbindMME(newMME, u)
			u.m.event(u.IMSI, "s1-handover", "cancelled", "by source eNB")
			return
		case s1ap.ProcHandoverNotification:
			src.ues.Add(-1)
			tgt.ues.Add(1)
			u.s1 = &s1conn{enb: tgt, enbID: tgtENB, mmeID: newMME}
			if t, ok := x.TAIIE(); ok {
				u.tai = t
			}
			if c, ok := x.ECGIIE(); ok {
				u.ecgi = c
			}
			var bearers []*Bearer
			for _, b := range u.allBearers() {
				if a, ok := admittedSet[b.EBI]; ok {
					f := fteidFor(gtpv2.IfS1UeNB, a.TEID, ident.IPFromBytes(a.Addr))
					b.ENBU = &f
					bearers = append(bearers, b)
				}
			}
			if err := u.modifyBearers(bearers, true); err != nil {
				u.m.log.Warn("modify bearer after S1 handover failed", "imsi", u.IMSI, "err", err)
			}
			if u.indirectFwd {
				u.startTimer(tIndirectFwd, indirectHoldTime)
			}
			enb := srcENB
			src.send(s1ap.UEContextReleaseCommand(srcMME, &enb, s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNSuccessfulHandover}), true, srcMME)
			u.m.ues.unbindMME(srcMME, u)
			u.m.event(u.IMSI, "s1-handover", "success", fmt.Sprintf("from %s to %s", src.label(), tgt.label()))
			return
		}
	}
}
