package mme

// S1-based handover with MME relocation (TS 23.401 5.5.1.2.2): this MME as
// the source (Forward Relocation towards the target MME or AMF) and as the
// target (admitting a UE handed over from another MME or, over N26, from
// 5GS).

import (
	"fmt"
	"net"
	"time"

	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
)

// evRelocation starts an inbound relocation on a fresh context.
type evRelocation struct {
	peer *net.UDPAddr
	msg  *gtpv2.Message
}

func s1CauseToF(c s1ap.Cause) *gtpv2.IE { return gtpv2.FCause(0, c.Group, c.Value) }

func fCauseToS1(ie *gtpv2.IE) s1ap.Cause {
	if t, v, ok := gtpv2.ParseFCause(ie); ok && t <= gtpv2.FCauseMisc {
		return s1ap.Cause{Group: t, Value: v}
	}
	return s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNS1IntraSystemHOTriggered}
}

// targetIDForENB converts an S1AP target eNB into a GTP Target Identification.
func targetIDForENB(t s1ap.TargetENB) gtpv2.TargetID {
	typ := gtpv2.TargetMacroENB
	switch t.ENB.Kind {
	case 1:
		typ = gtpv2.TargetHomeENB
	case 2, 3:
		typ = gtpv2.TargetExtMacroENB
	}
	return gtpv2.TargetID{Type: typ, PLMN: t.TAI.PLMN, ID: t.ENB.ID, TAC: uint32(t.TAI.TAC)}
}

// enbForTarget converts a GTP Target Identification back to a global eNB ID.
func enbForTarget(t gtpv2.TargetID) (s1ap.GlobalENBID, bool) {
	g := s1ap.GlobalENBID{PLMN: t.PLMN, ID: t.ID}
	switch t.Type {
	case gtpv2.TargetMacroENB:
		g.Kind = 0
	case gtpv2.TargetHomeENB:
		g.Kind = 1
	case gtpv2.TargetExtMacroENB:
		g.Kind = 3
		if t.ID <= 0x3ffff {
			g.Kind = 2
		}
	default:
		return g, false
	}
	return g, true
}

// relocateOut hands the UE to the MME (or AMF) serving the target cell.
func (u *UE) relocateOut(e *evS1, peer *poolPeer, tid gtpv2.TargetID, hoType uint8, cause s1ap.Cause, container []byte, direct bool) {
	m := u.m
	src := e.enb
	srcMME, srcENB := u.s1.mmeID, u.s1.enbID
	label := kindLabel(peer)
	fail := func(c s1ap.Cause, why string) {
		src.send(s1ap.HandoverPreparationFailure(srcMME, srcENB, c), true, srcMME)
		m.event(u.IMSI, "s1-handover", "failure", fmt.Sprintf("to %s: %s", peer.name(), why))
		m.log.Info("inter-MME handover failed", "imsi", u.IMSI, "peer", peer.name(), "reason", why)
	}
	st := u.s10Bind(peer)
	ncc, nh := u.nextHop()
	mm := u.mmContext()
	mm.NH, mm.NCC = nh, ncc
	req := gtpv2.New(gtpv2.ForwardRelocationRequest, 0, true, gtpv2.IMSI(u.IMSI), u.s10FTEID().IE(0))
	for _, pc := range u.pdnConnections() {
		req.Add(pc.IE(0))
	}
	if f := u.sgwFTEID(); f != nil {
		req.Add(f)
	}
	req.Add(mm.IE(0))
	if direct {
		req.Add(gtpv2.Flags(gtpv2.FlagDFI))
	}
	req.Add(gtpv2.FContainer(0, gtpv2.ContainerEUTRAN, container), tid.IE(), s1CauseToF(cause),
		gtpv2.PLMNID(0, tid.PLMN), u.timeZoneIE(), gtpv2.ServingNetwork(u.tai.PLMN))
	if u.MSISDN != "" {
		req.Add(gtpv2.MSISDN(u.MSISDN))
	}
	ctx, cancel := u.s11Context()
	rsp, err := m.s11Request(ctx, peer.addr, req)
	cancel()
	if err != nil {
		fail(s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNTS1RelocPrepExpiry}, err.Error())
		return
	}
	if c := rsp.Find(gtpv2.IECause, 0).U8(); !gtpv2.Accepted(c) {
		fail(s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNHOFailureInTarget}, fmt.Sprintf("%s refused (GTP cause %d)", peer.name(), c))
		return
	}
	if f, err := gtpv2.ParseFTEID(rsp.Find(gtpv2.IEFTEID, 0)); err == nil {
		st.remote = f.TEID
	}
	_, t2s, _ := gtpv2.ParseFContainer(rsp.Find(gtpv2.IEFContainer, 0))
	setup := map[uint8]bool{}
	var fwd, rel, targets []s1ap.ERAB
	for _, bc := range rsp.FindAll(gtpv2.IEBearerContext, 0) {
		ch := bc.Children()
		ebi := gtpv2.FindIE(ch, gtpv2.IEEBI, 0)
		if ebi == nil {
			continue
		}
		setup[ebi.U8()] = true
		if direct {
			if f, err := gtpv2.ParseFTEID(gtpv2.FindIE(ch, gtpv2.IEFTEID, 0)); err == nil {
				fwd = append(fwd, s1ap.ERAB{ID: ebi.U8(), DLAddr: ident.IPBytes(f.IP()), DLTEID: f.TEID})
			}
			continue
		}
		// Indirect: forward to the target SGW's tunnel (instance 2), or
		// straight to the target eNB's forwarding address.
		f, err := gtpv2.ParseFTEID(gtpv2.FindIE(ch, gtpv2.IEFTEID, 2))
		if err != nil {
			f, err = gtpv2.ParseFTEID(gtpv2.FindIE(ch, gtpv2.IEFTEID, 0))
		}
		if err == nil {
			targets = append(targets, s1ap.ERAB{ID: ebi.U8(), DLAddr: ident.IPBytes(f.IP()), DLTEID: f.TEID})
		}
	}
	if len(targets) > 0 {
		fwd = u.indirectFor(targets)
	}
	for _, b := range u.allBearers() {
		if !setup[b.EBI] {
			rel = append(rel, s1ap.ERAB{ID: b.EBI, Cause: s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNHOFailureInTarget}})
		}
	}
	src.send(s1ap.HandoverCommand(srcMME, srcENB, hoType, fwd, rel, t2s), true, srcMME)

	cancelTarget := func() {
		c := gtpv2.New(gtpv2.RelocationCancelRequest, st.remote, true, gtpv2.IMSI(u.IMSI))
		ctx, cancel := u.s11Context()
		defer cancel()
		if _, err := m.s11Request(ctx, peer.addr, c); err != nil {
			m.log.Warn("relocation cancel request failed", "imsi", u.IMSI, "peer", peer.name(), "err", err)
		}
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		ev, err := u.await(time.Until(deadline), func(ev event) bool {
			return u.matchS1ID(srcMME, s1ap.Initiating, s1ap.ProcENBStatusTransfer, s1ap.ProcHandoverCancel)(ev) ||
				u.matchS10(gtpv2.ForwardRelocationCompleteNotification)(ev)
		})
		if err != nil {
			if err == errTimeout {
				cancelTarget()
				m.event(u.IMSI, "s1-handover", "failure", "relocation to "+peer.name()+" timed out")
			}
			u.deleteIndirectTunnels()
			return
		}
		switch x := ev.(type) {
		case *evS1:
			if x.pdu.Code == s1ap.ProcHandoverCancel {
				cancelTarget()
				u.deleteIndirectTunnels()
				src.send(s1ap.HandoverCancelAck(srcMME, srcENB), true, srcMME)
				m.event(u.IMSI, "s1-handover", "cancelled", "by source eNB")
				return
			}
			fac := gtpv2.New(gtpv2.ForwardAccessContextNotification, st.remote, true,
				gtpv2.FContainer(0, gtpv2.ContainerEUTRAN, x.pdu.Get(s1ap.IDENBStatusTransferTransparentContainer)))
			ctx, cancel := u.s11Context()
			if _, err := m.s11Request(ctx, peer.addr, fac); err != nil {
				m.log.Warn("forward access context notification failed", "imsi", u.IMSI, "err", err)
			}
			cancel()
		case *evS11:
			m.replyS11(x.peer, x.msg, gtpv2.New(gtpv2.ForwardRelocationCompleteAck, st.remote, true, gtpv2.Cause(gtpv2.CauseAccepted)))
			st.transferred = true
			st.sgwChanged = gtpv2.HasFlag(x.msg.Find(gtpv2.IEIndication, 0), gtpv2.FlagSGWCI) || peer.isAMF()
			if u.indirectFwd {
				u.startTimer(tIndirectFwd, indirectHoldTime)
			}
			u.handOff(fmt.Sprintf("S1 handover to %s (%s)", peer.name(), label))
			m.event(u.IMSI, "s1-handover", "success", fmt.Sprintf("from %s to %s over %s", src.label(), peer.name(), label))
			return
		}
	}
}

// relocateIn admits a UE handed over from another MME (S10) or from 5GS
// (N26): it takes over the security context and sessions, prepares the
// target eNB and completes the relocation with the source node.
func (u *UE) relocateIn(e *evRelocation) {
	m := u.m
	req := e.msg
	u.procedure = "s1-handover-in"
	peer := m.peerByAddr(e.peer)
	sender, _ := gtpv2.ParseFTEID(req.Find(gtpv2.IEFTEID, 0))
	reply := func(c uint8, ies ...*gtpv2.IE) {
		m.replyS11(e.peer, req, gtpv2.New(gtpv2.ForwardRelocationResponse, sender.TEID, true, append([]*gtpv2.IE{gtpv2.Cause(c)}, ies...)...))
	}
	abandon := func(c uint8, why string) {
		reply(c)
		m.log.Info("inbound relocation refused", "peer", peer.name(), "reason", why)
		m.event(decodeIMSI(req.Find(gtpv2.IEIMSI, 0)), "s1-handover", "failure", "from "+peer.name()+": "+why)
		if u.IMSI == "" {
			u.s10Unbind()
		}
	}
	imsi := decodeIMSI(req.Find(gtpv2.IEIMSI, 0))
	mm, err := gtpv2.ParseMMContext(req.Find(gtpv2.IEMMContextEPS, 0))
	if err != nil {
		abandon(gtpv2.CauseMandatoryIEIncorrect, err.Error())
		return
	}
	tid, err := gtpv2.ParseTargetID(req.Find(gtpv2.IETargetID, 0))
	if err != nil {
		abandon(gtpv2.CauseMandatoryIEMissing, err.Error())
		return
	}
	_, container, ok := gtpv2.ParseFContainer(req.Find(gtpv2.IEFContainer, 0))
	if !ok {
		abandon(gtpv2.CauseMandatoryIEMissing, "no E-UTRAN transparent container")
		return
	}
	var pdns []*gtpv2.PDNConnection
	for _, ie := range req.FindAll(gtpv2.IEPDNConnection, 0) {
		pc, err := gtpv2.ParsePDNConnection(ie)
		if err != nil {
			abandon(gtpv2.CauseMandatoryIEIncorrect, err.Error())
			return
		}
		pdns = append(pdns, pc)
	}
	if len(pdns) == 0 {
		abandon(gtpv2.CauseMandatoryIEMissing, "no PDN connections")
		return
	}
	op := m.operatorForIMSI(imsi)
	if op == nil || m.operatorForPLMN(tid.PLMN) == nil {
		abandon(gtpv2.CauseTargetAccessRestricted, "IMSI or target PLMN not served here")
		return
	}
	gid, ok := enbForTarget(tid)
	tgt := m.findENB(gid)
	if !ok || tgt == nil {
		abandon(gtpv2.CauseRelocationFailure, fmt.Sprintf("target eNB %s not connected", gid))
		return
	}
	fromAMF := peer.isAMF()
	st := u.s10Bind(peer)
	st.remote = sender.TEID
	u.op = op
	u.tai = ident.TAI{PLMN: tid.PLMN, TAC: uint16(tid.TAC)}
	u.adoptTransferred(imsi)
	u.importMMContext(mm)
	u.importPDNs(pdns)
	if msisdn := req.Find(gtpv2.IEMSISDN, 0); msisdn != nil {
		u.MSISDN = ident.DecodeTBCD(msisdn.Data)
	}
	sgwF, sgwErr := gtpv2.ParseFTEID(req.Find(gtpv2.IEFTEID, 1))
	relocate := sgwErr != nil || !u.sgwUsable(sgwF.IP())
	if relocate {
		if err := u.relocateSGW(); err != nil {
			u.pdns = nil
			abandon(gtpv2.CauseRelocationFailure, "SGW selection failed: "+err.Error())
			return
		}
	} else {
		u.useSGW(sgwF)
	}
	cause := fCauseToS1(req.Find(gtpv2.IEFCause, 0))
	direct := gtpv2.HasFlag(req.Find(gtpv2.IEIndication, 0), gtpv2.FlagDFI)
	newMME := m.allocMMEID()
	m.ues.bindMME(newMME, u, tgt)
	var erabs []s1ap.ERAB
	for _, b := range u.allBearers() {
		erabs = append(erabs, s1ap.ERAB{ID: b.EBI, Addr: ident.IPBytes(b.SGWU.IP()), TEID: b.SGWU.TEID, QoS: s1QoS(b.QoS)})
	}
	dl, ul := u.ueAMBR()
	ncc, nh := u.nextHop()
	plmn := tid.PLMN
	hoType := uint8(0)
	if fromAMF {
		hoType = s1ap.HOFivegsToEPS
	}
	tgt.send(s1ap.HandoverRequest(s1ap.HORequest{MMEUEID: newMME, HandoverType: hoType, Cause: cause, AMBRDL: dl, AMBRUL: ul,
		ERABs: erabs, Container: container, SecCaps: u.s1SecCaps(), NCC: ncc, NH: nh, ServingPLMN: &plmn,
		NRSecCaps: u.nrSecCaps()}), true, newMME)
	ev, err := u.await(10*time.Second, func(ev event) bool {
		return u.matchS1ID(newMME, s1ap.Successful, s1ap.ProcHandoverResourceAllocation)(ev) ||
			u.matchS1ID(newMME, s1ap.Unsuccessful, s1ap.ProcHandoverResourceAllocation)(ev)
	})
	drop := func() {
		u.deleteIndirectTunnels()
		m.ues.unbindMME(newMME, u)
		if relocate {
			u.deleteAllSessions(false)
		}
		u.pdns = nil
		u.dropTunnel()
		u.s10Unbind()
		u.emm = emmDeregistered
		u.cancelTimers()
		m.ues.remove(u)
	}
	if err != nil || ev.(*evS1).pdu.Type == s1ap.Unsuccessful {
		why := "no response from target eNB"
		if err == nil {
			c, _ := ev.(*evS1).pdu.CauseIE()
			why = "target eNB rejected: " + c.String()
		}
		reply(gtpv2.CauseRelocationFailure, gtpv2.FCause(0, gtpv2.FCauseRadioNetwork, s1ap.RNHOFailureInTarget))
		m.event(imsi, "s1-handover", "failure", "from "+peer.name()+": "+why)
		drop()
		return
	}
	ack := ev.(*evS1).pdu
	tgtENB, _ := ack.ENBUEID()
	admitted, _ := s1ap.DecERABList(ack.Get(s1ap.IDERABAdmittedList), s1ap.KindAdmitted)
	t2s, _ := s1ap.DecOctets(ack.Get(s1ap.IDTargetToSourceTransparentContainer))
	admittedSet := map[uint8]s1ap.ERAB{}
	indirect := map[uint8]s1ap.ERAB{}
	if !direct {
		for _, x := range u.indirectFor(admitted) {
			indirect[x.ID] = x
		}
	}
	ies := []*gtpv2.IE{u.s10FTEID().IE(0)}
	for _, a := range admitted {
		admittedSet[a.ID] = a
		ch := []*gtpv2.IE{gtpv2.EBI(0, a.ID)}
		if a.DLAddr != nil {
			ch = append(ch, fteidFor(gtpv2.IfENBDLForwarding, a.DLTEID, ident.IPFromBytes(a.DLAddr)).IE(0))
		}
		if x, ok := indirect[a.ID]; ok {
			ch = append(ch, fteidFor(gtpv2.IfSGWDLForwarding, x.DLTEID, ident.IPFromBytes(x.DLAddr)).IE(2))
		}
		ies = append(ies, gtpv2.Grouped(gtpv2.IEBearerContext, 0, ch...))
	}
	ies = append(ies, gtpv2.FContainer(0, gtpv2.ContainerEUTRAN, t2s))
	reply(gtpv2.CauseAccepted, ies...)

	release := func(c uint8) {
		enb := tgtENB
		tgt.send(s1ap.UEContextReleaseCommand(newMME, &enb, s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: c}), true, newMME)
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		ev, err := u.await(time.Until(deadline), func(ev event) bool {
			return u.matchS1ID(newMME, s1ap.Initiating, s1ap.ProcHandoverNotification)(ev) ||
				u.matchS10(gtpv2.ForwardAccessContextNotification, gtpv2.RelocationCancelRequest)(ev) ||
				isRelocationCancelFor(ev, imsi)
		})
		if err != nil {
			if err == errTimeout {
				release(s1ap.RNTS1RelocOverallExpiry)
				m.event(imsi, "s1-handover", "failure", "inbound relocation timed out")
			}
			drop()
			return
		}
		switch x := ev.(type) {
		case *evS11:
			if x.msg.Type == gtpv2.RelocationCancelRequest {
				m.replyS11(x.peer, x.msg, gtpv2.New(gtpv2.RelocationCancelResponse, st.remote, true, gtpv2.Cause(gtpv2.CauseAccepted)))
				release(s1ap.RNHandoverCancelled)
				m.event(imsi, "s1-handover", "cancelled", "by source "+peer.name())
				drop()
				return
			}
			_, raw, _ := gtpv2.ParseFContainer(x.msg.Find(gtpv2.IEFContainer, 0))
			if raw != nil {
				tgt.send(s1ap.MMEStatusTransfer(newMME, tgtENB, raw), true, newMME)
			}
			m.replyS11(x.peer, x.msg, gtpv2.New(gtpv2.ForwardAccessContextAck, st.remote, true, gtpv2.Cause(gtpv2.CauseAccepted)))
		case *evS1:
			tgt.ues.Add(1)
			u.s1 = &s1conn{enb: tgt, enbID: tgtENB, mmeID: newMME}
			u.ecm = ecmConnected
			if t, ok := x.pdu.TAIIE(); ok {
				u.tai = t
			}
			if c, ok := x.pdu.ECGIIE(); ok {
				u.ecgi = c
			}
			u.emm, u.needULR, u.lastSeen = emmRegistered, true, time.Now()
			if u.attachedAt.IsZero() {
				u.attachedAt = time.Now()
			}
			note := gtpv2.New(gtpv2.ForwardRelocationCompleteNotification, st.remote, true)
			if relocate {
				note.Add(gtpv2.Flags(gtpv2.FlagSGWCI))
			}
			ctx, cancel := u.s11Context()
			if _, err := m.s11Request(ctx, peer.addr, note); err != nil {
				m.log.Warn("forward relocation complete notification unanswered", "imsi", imsi, "peer", peer.name(), "err", err)
			}
			cancel()
			var bearers []*Bearer
			for _, b := range u.allBearers() {
				if a, ok := admittedSet[b.EBI]; ok {
					f := fteidFor(gtpv2.IfS1UeNB, a.TEID, ident.IPFromBytes(a.Addr))
					b.ENBU = &f
					bearers = append(bearers, b)
				}
			}
			if err := u.modifyBearers(bearers, true); err != nil {
				m.log.Warn("modify bearer after inbound relocation failed", "imsi", imsi, "err", err)
			}
			if len(admittedSet) < len(u.allBearers()) {
				u.dropUnadmitted(admittedSet)
			}
			if u.indirectFwd {
				u.startTimer(tIndirectFwd, indirectHoldTime)
			}
			m.log.Info("inbound S1 handover complete", "imsi", imsi, "from", peer.name(), "interface", kindLabel(peer), "enb", tgt.label())
			m.event(imsi, "s1-handover", "success", fmt.Sprintf("from %s to %s over %s", peer.name(), tgt.label(), kindLabel(peer)))
			return
		}
	}
}

// isRelocationCancelFor matches a Relocation Cancel Request sent without a
// TEID but naming the IMSI.
func isRelocationCancelFor(ev event, imsi string) bool {
	e, ok := ev.(*evS11)
	return ok && e.msg.Type == gtpv2.RelocationCancelRequest && decodeIMSI(e.msg.Find(gtpv2.IEIMSI, 0)) == imsi
}

// dropUnadmitted releases bearers the target eNB did not admit.
func (u *UE) dropUnadmitted(admitted map[uint8]s1ap.ERAB) {
	var ebis []uint8
	for _, b := range u.allBearers() {
		if _, ok := admitted[b.EBI]; !ok {
			if p := u.pdnByEBI(b.EBI); p != nil && p.EBI != b.EBI {
				ebis = append(ebis, b.EBI)
			}
		}
	}
	for _, ebi := range ebis {
		if p, _ := u.bearer(ebi); p != nil {
			delete(p.Bearers, ebi)
		}
	}
}
