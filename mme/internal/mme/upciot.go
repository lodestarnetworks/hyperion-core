package mme

// User plane CIoT EPS optimisation (TS 23.401 5.3.4A, 5.3.5A): instead of
// releasing an idle UE's S1 connection, the eNodeB suspends it, keeping the
// UE's AS context. The MME releases the S1-U access bearers at the SGW and
// moves the UE to ECM-IDLE but keeps the S1AP association and the eNodeB
// tunnel endpoints; a resume restores them with a single Modify Bearer.

import (
	"fmt"
	"time"

	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/nas"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
)

// wantsUPCIoT decides whether the UE uses the user plane optimisation: it
// supports it and did not ask for the control plane one.
func (u *UE) wantsUPCIoT(req *nas.Message) bool {
	if !u.m.cfg.CIoT.UserPlane || !u.capBit(5, 0x08) {
		return false
	}
	aut, _ := req.U8(nas.FAdditionalUpdType)
	return aut>>1&3 != 1
}

// onSuspend handles UE CONTEXT SUSPEND REQUEST.
func (u *UE) onSuspend(e *evS1) {
	p := e.pdu
	mme, _ := p.MMEUEID()
	enb, _ := p.ENBUEID()
	if u.s1 == nil || e.enb != u.s1.enb || mme != u.s1.mmeID {
		return
	}
	if !u.upCIoT {
		// Not agreed with this UE: release the connection normally.
		u.releaseAccessBearers()
		u.releaseS1(s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNUserInactivity})
		return
	}
	u.procedure = "suspend"
	kept := map[uint8]gtpv2.FTEID{}
	for _, b := range u.allBearers() {
		if b.ENBU != nil {
			kept[b.EBI] = *b.ENBU
		}
	}
	u.releaseAccessBearers()
	e.enb.send(s1ap.UEContextSuspendResponse(mme, enb), true, mme)
	s := *u.s1
	u.suspended, u.suspendedFTEIDs = &s, kept
	// ECM-IDLE, but the MME UE S1AP ID stays bound for the resume.
	u.s1.enb.ues.Add(-1)
	u.s1 = nil
	u.ecm = ecmIdle
	u.idleSince = time.Now()
	u.startTimer(tMobileReachable, u.periodicTAU()+4*time.Minute)
	u.m.met.procs.With("suspend", "success").Inc()
	u.m.event(u.IMSI, "suspend", "success", fmt.Sprintf("%d bearers kept at the eNodeB", len(kept)))
}

// onResume handles UE CONTEXT RESUME REQUEST.
func (u *UE) onResume(e *evS1) {
	p := e.pdu
	mme, _ := p.MMEUEID()
	enb, _ := p.ENBUEID()
	sp := u.suspended
	if sp == nil || sp.mmeID != mme || u.emm != emmRegistered {
		e.enb.send(s1ap.UEContextResumeFailure(mme, enb, s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNUnknownMMEUES1APID}), true, mme)
		u.m.met.procs.With("resume", "failure").Inc()
		return
	}
	u.procedure = "resume"
	failed := map[uint8]bool{}
	if list, err := s1ap.DecERABList(p.Get(s1ap.IDERABFailedToResumeListResumeReq), s1ap.KindWithCause); err == nil {
		for _, r := range list {
			failed[r.ID] = true
		}
	}
	u.suspended = nil
	u.s1 = &s1conn{enb: e.enb, enbID: enb, mmeID: mme}
	e.enb.ues.Add(1)
	u.ecm = ecmConnected
	u.stopTimer(tMobileReachable)
	u.stopTimer(tImplicitDetach)
	var bearers []*Bearer
	for ebi, f := range u.suspendedFTEIDs {
		if _, b := u.bearer(ebi); b != nil && !failed[ebi] {
			ft := f
			b.ENBU = &ft
			bearers = append(bearers, b)
		}
	}
	u.suspendedFTEIDs = nil
	if len(bearers) > 0 {
		if err := u.modifyBearers(bearers, true); err != nil {
			e.enb.send(s1ap.UEContextResumeFailure(mme, enb, s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNUnspecified}), true, mme)
			u.dropS1()
			u.m.met.procs.With("resume", "failure").Inc()
			u.m.event(u.IMSI, "resume", "failure", err.Error())
			return
		}
	}
	ncc, nh := u.nextHop()
	e.enb.send(s1ap.UEContextResumeResponse(mme, enb, ncc, nh), true, mme)
	u.m.met.procs.With("resume", "success").Inc()
	u.m.event(u.IMSI, "resume", "success", fmt.Sprintf("%d bearers resumed", len(bearers)))
	u.onConnected()
}

// clearSuspend forgets a suspended S1 association when the UE comes back
// with a new connection instead of resuming.
func (u *UE) clearSuspend() {
	if u.suspended == nil {
		return
	}
	u.m.ues.unbindMME(u.suspended.mmeID, u)
	u.suspended, u.suspendedFTEIDs = nil, nil
}
