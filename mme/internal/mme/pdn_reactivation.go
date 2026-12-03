package mme

import (
	"errors"
	"time"

	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/nas"
)

// confirmPDNReactivation processes a linked-bearer Delete Bearer Request with
// GTP cause 8 on the UE's serialized event loop. The SGW owns the deletion;
// the MME acknowledges it only after protected NAS completion by the same UE.
func (u *UE) confirmPDNReactivation(e *evS11) {
	req := e.msg
	remote := u.remoteTEID()
	reply := func(cause uint8, ies ...*gtpv2.IE) {
		u.m.replyS11(e.peer, req, gtpv2.New(gtpv2.DeleteBearerResponse, remote, true, gtpv2.Cause(cause)).Add(ies...))
	}
	linked := gtpv2.FindAllIE(req.IEs, gtpv2.IEEBI, 0)
	if len(linked) != 1 || len(linked[0].Data) != 1 || len(gtpv2.FindAllIE(req.IEs, gtpv2.IEEBI, 1)) != 0 ||
		len(gtpv2.FindAllIE(req.IEs, gtpv2.IECause, 0)) != 1 || req.Find(gtpv2.IEPTI, 0).U8() != 0 {
		reply(gtpv2.CauseMandatoryIEIncorrect)
		return
	}
	ebi := linked[0].U8()
	p := u.pdnByEBI(ebi)
	if p == nil || u.s11 == nil || e.peer.Port != u.s11.sgw.Port || !e.peer.IP.Equal(u.s11.sgw.IP) || u.s11.local != req.TEID {
		reply(gtpv2.CauseContextNotFound)
		return
	}
	if e.resumingPDN != nil && e.resumingPDN != p {
		reply(gtpv2.CauseContextNotFound)
		return
	}
	e.resumingPDN = p
	if u.emm != emmRegistered || u.sec == nil || !u.sec.Active || u.sec.IntAlg == 0 || len(u.sec.KNASInt) != 16 || u.inPSM() {
		reply(gtpv2.CauseUnableToPageUE)
		return
	}
	if !u.waitForConnection(e) {
		return
	}
	if u.s1 == nil {
		reply(gtpv2.CauseUnableToPageUE)
		return
	}
	u.procedure = "pdn-reactivation"
	last := len(u.pdns) == 1
	outbound := nas.NewESM(nas.DeactBearerReq, ebi, 0).SetU8(nas.FESMCause, nas.ESMReactivationRequested)
	expect := nas.DeactBearerAcc
	timer := 8 * time.Second // T3495
	if last {
		outbound = nas.NewEMM(nas.DetachRequest).SetU8(nas.FDetachType, 1).SetU8(nas.FSpare, 0)
		expect = nas.DetachAccept
		timer = sec2(u.m.cfg.NAS.T3422Sec)
	}
	link, security, path := u.s1, u.sec, u.s11
	floor := security.ULCount
	matches := u.matchNAS(expect)
	confirmed := func(event event) bool {
		if !matches(event) {
			return false
		}
		ack := event.(*evNAS)
		return u.s1 == link && u.sec == security && u.s11 == path && ack.enb == link.enb && ack.enbID == link.enbID &&
			validReactivationAck(ack, floor, last, ebi)
	}
	for attempt := 0; attempt < 5; attempt++ {
		if u.s1 != link || u.s11 != path || u.sec != security || u.sendNAS(outbound) != nil {
			reply(gtpv2.CauseUENotResponding)
			return
		}
		_, err := u.await(timer, confirmed)
		if errors.Is(err, errTimeout) {
			continue
		}
		if err != nil {
			reply(gtpv2.CauseUENotResponding)
			return
		}
		// Cache the response under the original S11 tunnel before removing
		// the last PDN can release it. Retries receive the same final response.
		reply(gtpv2.CauseAccepted, gtpv2.EBI(0, ebi))
		var ebis []uint8
		for _, b := range sortedBearers(p) {
			ebis = append(ebis, b.EBI)
		}
		u.removePDN(p)
		if last {
			u.finishNetworkDetach("reactivation requested for the last PDN")
		} else {
			u.releaseBearers(ebis, nil, causeNASNormal)
		}
		u.m.event(u.IMSI, "pdn-reactivation", "success", p.APN)
		return
	}
	reply(gtpv2.CauseUENotResponding)
}

func validReactivationAck(ack *evNAS, floor uint32, last bool, ebi uint8) bool {
	// NAS COUNT is 24 bits. Include a fresh count at wraparound.
	if !ack.integrity || ack.err != nil || (ack.count-floor)&0xffffff >= 1<<23 {
		return false
	}
	if last {
		return ack.msg.Type == nas.DetachAccept
	}
	return ack.msg.Type == nas.DeactBearerAcc && ack.msg.PTI == 0 && ack.msg.EBI == ebi
}
