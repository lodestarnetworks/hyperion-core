package mme

// SMS in MME (TS 23.272 annex C, TS 24.301 5.6.3): the MME terminates the
// short message control protocol (CP, TS 24.011) towards the UE and relays
// the relay protocol to an SMS centre over Diameter SGd (TS 29.338). Mobile
// originated messages become MO-Forward-Short-Message requests; mobile
// terminated ones arrive as MT-Forward-Short-Message requests, page the UE
// when needed and are answered with the UE's delivery report. When the SMS
// centre was told the UE is absent (or its memory was full), the MME sends
// the HSS an S6a NOTIFY with Alert-Reason once the UE is back.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/nas"
	"lodestarnetworks.co.uk/mme/internal/sms"
)

// SMSC is the SGd client towards the SMS centre.
type SMSC interface {
	MOForward(ctx context.Context, imsi, msisdn string, sc, tpdu []byte) (*diameter.MOResult, error)
}

// SetSMSC installs the SGd client (SMS in MME).
func (m *MME) SetSMSC(s SMSC) { m.smsc = s }

type smsCentreAlerter interface {
	AlertServiceCentre(context.Context, string, string, []byte) error
}

type evSCAlertResult struct{ err error }

type alertNotifier interface {
	NotifyAlert(ctx context.Context, imsi string, reason uint32, d diameter.Destination) error
}

const (
	cpRetries   = 2  // TC1M retransmissions (TS 24.011 5.3.2.1)
	maxMTQueued = 8  // queued mobile terminated messages per UE
	maxCPTI     = 7  // TI values 0-6
	smsMOWait   = 30 // seconds to wait for the SMS centre
)

type evMTSMS struct {
	direct bool
	req    *diameter.MTRequest
	done   chan diameter.MTOutcome
}

type evMOResult struct {
	ti  uint8
	mr  uint8
	res *diameter.MOResult
	err error
}

type evSMMAResult struct {
	ti, mr uint8
	err    error
}

// smsReply is a CP-DATA the MME sent and keeps until the CP-ACK.
type smsReply struct {
	cp    []byte
	tries int
}

type smsMT struct {
	req     *diameter.MTRequest
	done    chan diameter.MTOutcome
	ti, mr  uint8
	cp      []byte // CP-DATA carrying the RP-DATA
	sent    bool
	tries   int
	cpAcked bool
}

type smsState struct {
	replies     map[uint8]*smsReply // MO transactions: our RP answer awaiting the CP-ACK, by TI
	busy        map[uint8]bool      // MO transactions waiting for the SMS centre
	mt          *smsMT
	queue       []*smsMT
	nextTI      uint8
	nextMR      uint8
	centreAlert *evSCAlertResult // one in-flight ALR, invalidated on detach
	mnrf        bool             // the SMS centre was told the UE is not reachable
	mcef        bool             // the UE's memory was full
}

func (u *UE) smsSt() *smsState {
	if u.sms == nil {
		u.sms = &smsState{replies: map[uint8]*smsReply{}, busy: map[uint8]bool{}}
	}
	return u.sms
}

// smsRegister decides the non-EPS part of a combined attach or TAU when SMS
// in MME is used: "SMS only" when the HSS registered this MME for SMS (or
// registration is not required).
func (u *UE) smsRegister() (bool, uint8, error) {
	c := u.m.cfg.SMS
	if (c.RequireHSSRegistration || c.SubscribeEPSOnlyAttach) && (u.sub == nil || !u.sub.SMSRegistered) {
		u.smsReg = false
		return false, uint8(u.m.cfg.NAS.CombinedAttachCause), nil
	}
	u.smsReg = true
	return true, 0, nil
}

// addSMSOnlyResult marks a combined accept "SMS only" with the configured
// non-broadcast LAI.
func (u *UE) addSMSOnlyResult(acc *nas.Message) {
	plmn, lac := u.tai.PLMN, uint16(1)
	if p, l, err := config.ParseLAI(u.m.cfg.SMS.LAI); err == nil {
		plmn, lac = p, l
	}
	acc.Set(nas.FLAI, append(append([]byte{}, plmn[:]...), byte(lac>>8), byte(lac)))
	acc.SetU8(nas.FAddUpdateResult, 2) // SMS only
}

func (u *UE) sendSMS(cp *sms.CP) {
	u.sendNAS(nas.NewEMM(nas.DLNASTransport).Set(nas.FNASContainer, cp.Marshal()))
}

func (u *UE) sendSMSRaw(b []byte) {
	u.sendNAS(nas.NewEMM(nas.DLNASTransport).Set(nas.FNASContainer, b))
}

// smsUplink handles an UPLINK NAS TRANSPORT carrying a CP message.
func (u *UE) smsUplink(e *evNAS) {
	cp, err := sms.ParseCP(e.msg.Get(nas.FNASContainer))
	if err != nil {
		if cp != nil && cp.Type != sms.CPAck && cp.Type != sms.CPError {
			u.sendSMS(&sms.CP{TI: cp.TI, ToOrig: !cp.ToOrig, Type: sms.CPError, Cause: sms.CPTypeNonExistent})
		}
		u.m.met.causes.With("sms", "malformed-cp").Inc()
		return
	}
	st := u.smsSt()
	if !cp.ToOrig { // a transaction the UE started (mobile originated)
		switch cp.Type {
		case sms.CPData:
			u.sendSMS(&sms.CP{TI: cp.TI, ToOrig: true, Type: sms.CPAck})
			if st.busy[cp.TI] || st.replies[cp.TI] != nil {
				return // retransmission of a message already being handled
			}
			u.smsMO(cp.TI, cp.RPDU)
		case sms.CPAck, sms.CPError:
			delete(st.replies, cp.TI)
			if len(st.replies) == 0 && (st.mt == nil || st.mt.cpAcked) {
				u.stopTimer(tSMSCP)
			}
		}
		return
	}
	mt := st.mt
	if mt == nil || mt.ti != cp.TI || !mt.sent {
		if cp.Type == sms.CPData {
			u.sendSMS(&sms.CP{TI: cp.TI, ToOrig: false, Type: sms.CPError, Cause: sms.CPInvalidTI})
		}
		return
	}
	switch cp.Type {
	case sms.CPAck:
		mt.cpAcked = true
	case sms.CPError:
		u.finishMT(diameter.MTOutcome{Code: diameter.ErrorSMDeliveryFailure, Experimental: true,
			FailureCause: int(diameter.SMFailEquipmentProtocolError), Absent: -1}, fmt.Sprintf("CP-ERROR cause %d", cp.Cause))
	case sms.CPData:
		mt.cpAcked = true
		u.sendSMS(&sms.CP{TI: cp.TI, ToOrig: false, Type: sms.CPAck})
		rp, err := sms.ParseRP(cp.RPDU)
		switch {
		case err != nil || rp.MR != mt.mr:
			u.finishMT(diameter.MTOutcome{Code: diameter.ErrorSMDeliveryFailure, Experimental: true,
				FailureCause: int(diameter.SMFailEquipmentProtocolError), Absent: -1}, "malformed or unexpected RP message")
		case rp.MTI == sms.RPAckMS:
			u.finishMT(diameter.MTOutcome{Code: diameter.Success, Report: rp.UserData, FailureCause: -1, Absent: -1}, "")
		case rp.MTI == sms.RPErrorMS:
			fc := diameter.SMFailEquipmentProtocolError
			if rp.Cause == sms.RPMemoryExceeded {
				fc, st.mcef = diameter.SMFailMemoryCapacityExceeded, true
			}
			u.finishMT(diameter.MTOutcome{Code: diameter.ErrorSMDeliveryFailure, Experimental: true, FailureCause: int(fc),
				Diagnostic: rp.UserData, Report: rp.UserData, Absent: -1}, fmt.Sprintf("RP-ERROR cause %d", rp.Cause))
		default:
			u.finishMT(diameter.MTOutcome{Code: diameter.ErrorSMDeliveryFailure, Experimental: true,
				FailureCause: int(diameter.SMFailEquipmentProtocolError), Absent: -1}, "unexpected RP message type")
		}
	}
}

// smsMO handles the RP message of a mobile originated transaction.
func (u *UE) smsMO(ti uint8, rpdu []byte) {
	st := u.smsSt()
	rp, err := sms.ParseRP(rpdu)
	if err != nil {
		mr := uint8(0)
		if len(rpdu) > 1 {
			mr = rpdu[1]
		}
		u.smsReply(ti, &sms.RP{MTI: sms.RPErrorN, MR: mr, Cause: sms.RPInvalidMandatory})
		return
	}
	switch rp.MTI {
	case sms.RPDataMS:
		sc := u.moServiceCentre(rp)
		if u.m.smsc == nil || !u.smsReg {
			u.smsReply(ti, &sms.RP{MTI: sms.RPErrorN, MR: rp.MR, Cause: sms.RPNotSubscribed})
			return
		}
		if len(sc) == 0 {
			u.smsReply(ti, &sms.RP{MTI: sms.RPErrorN, MR: rp.MR, Cause: sms.RPInvalidMandatory})
			return
		}
		st.busy[ti] = true
		smsc, imsi, msisdn, tpdu := u.m.smsc, u.IMSI, u.MSISDN, rp.UserData
		u.m.event(u.IMSI, "sms-mo", "submitted", fmt.Sprintf("%d octets to the SMS centre", len(tpdu)))
		go func() {
			ctx, cancel := context.WithTimeout(u.m.ctx, smsMOWait*time.Second)
			defer cancel()
			res, err := smsc.MOForward(ctx, imsi, msisdn, sc, tpdu)
			u.post(&evMOResult{ti: ti, mr: rp.MR, res: res, err: err})
		}()
	case sms.RPSMMA:
		st.busy[ti] = true
		u.smsAlert(diameter.AlertUEMemoryAvailable, func(err error) { u.post(&evSMMAResult{ti: ti, mr: rp.MR, err: err}) })
	default:
		u.smsReply(ti, &sms.RP{MTI: sms.RPErrorN, MR: rp.MR, Cause: sms.RPTypeNonExistent})
	}
}

// Keep the RP destination mandatory even when the interconnect uses a fixed SC-Address.
func (u *UE) moServiceCentre(rp *sms.RP) []byte {
	dest := sms.SCAddress(rp.DA)
	if u.m.cfg.SMS.ServiceCentreAddress == "" {
		return dest
	}
	if len(dest) == 0 || len(rp.DA) > 11 || len(rp.OA) != 0 || len(rp.UserData) > 233 {
		return nil
	}
	return ident.EncodeTBCD(u.m.cfg.SMS.ServiceCentreAddress)
}

// onMOResult answers the UE once the SMS centre replied.
func (u *UE) onMOResult(e *evMOResult) {
	st := u.smsSt()
	delete(st.busy, e.ti)
	rp := &sms.RP{MTI: sms.RPAckN, MR: e.mr}
	result := "success"
	switch {
	case e.err != nil:
		rp.MTI, rp.Cause, result = sms.RPErrorN, sms.RPNetworkOutOfOrder, "smsc-unreachable"
		if errors.Is(e.err, context.DeadlineExceeded) {
			rp.Cause = sms.RPTemporaryFailure
		}
	case e.res.OK():
		rp.UserData = e.res.Report
	default:
		rp.MTI, rp.Cause, rp.UserData, result = sms.RPErrorN, moCause(e.res), e.res.Report, "rejected"
	}
	u.m.met.procs.With("sms-mo", result).Inc()
	u.m.event(u.IMSI, "sms-mo", result, fmt.Sprintf("RP cause %d", rp.Cause))
	if u.s1 == nil {
		u.m.log.Info("SMS centre answer dropped: UE no longer connected", "imsi", u.IMSI)
		return
	}
	u.smsReply(e.ti, rp)
}

func (u *UE) onSMMAResult(e *evSMMAResult) {
	st := u.smsSt()
	delete(st.busy, e.ti)
	rp := &sms.RP{MTI: sms.RPAckN, MR: e.mr}
	if e.err != nil {
		rp.MTI, rp.Cause = sms.RPErrorN, sms.RPTemporaryFailure
	} else {
		st.mcef = false
	}
	if u.s1 != nil {
		u.smsReply(e.ti, rp)
	}
}

// moCause maps an SGd failure to an RP cause (TS 24.011 table 8.4).
func moCause(r *diameter.MOResult) uint8 {
	if !r.Experimental {
		switch r.Code {
		case diameter.TooBusy:
			return sms.RPCongestion
		default:
			return sms.RPTemporaryFailure
		}
	}
	switch r.Code {
	case diameter.ErrorUserUnknown:
		return sms.RPUnknownSubscriber
	case diameter.ErrorServiceBarred:
		return sms.RPCallBarred
	case diameter.ErrorServiceNotSubscribed:
		return sms.RPNotSubscribed
	case diameter.ErrorFacilityNotSupported:
		return sms.RPNotImplemented
	case diameter.ErrorIllegalUser, diameter.ErrorIllegalEquipment:
		return sms.RPFacilityRejected
	case diameter.ErrorSMDeliveryFailure:
		switch uint32(r.FailureCause) {
		case diameter.SMFailUnknownServiceCentre:
			return sms.RPUnassignedNumber
		case diameter.SMFailSCCongestion:
			return sms.RPCongestion
		case diameter.SMFailUserNotSCUser:
			return sms.RPFacilityRejected
		}
	}
	return sms.RPTransferRejected
}

// smsReply sends the network's RP answer of a mobile originated transaction
// and keeps it for retransmission until the CP-ACK.
func (u *UE) smsReply(ti uint8, rp *sms.RP) {
	st := u.smsSt()
	b := (&sms.CP{TI: ti, ToOrig: true, Type: sms.CPData, RPDU: rp.Marshal()}).Marshal()
	st.replies[ti] = &smsReply{cp: b}
	u.sendSMSRaw(b)
	u.startTimer(tSMSCP, sec2(max(u.m.cfg.SMS.CPTimerSec, 1)))
}

// onMTSMS queues a mobile terminated message from the SMS centre.
func (u *UE) onMTSMS(e *evMTSMS) {
	st := u.smsSt()
	switch {
	case e.direct && (u.emm != emmRegistered || !u.smsReg || u.m.ues.byIMSI(e.req.IMSI) != u):
		e.done <- directMTAbsent()
		return
	case u.emm != emmRegistered:
		e.done <- absentOutcome(diameter.AbsentIMSIDetached, time.Time{})
		return
	case !u.smsReg:
		e.done <- diameter.MTOutcome{Code: diameter.ErrorFacilityNotSupported, Experimental: true, FailureCause: -1, Absent: -1}
		return
	case u.inPSM():
		st.mnrf = true
		e.done <- absentOutcome(diameter.AbsentTemporarilyUnavailable, u.reachableAt())
		u.m.event(u.IMSI, "sms-mt", "absent", "UE in power saving mode")
		return
	case len(st.queue) >= maxMTQueued:
		e.done <- diameter.MTOutcome{Code: diameter.ErrorUserBusyForMTSMS, Experimental: true, FailureCause: -1, Absent: -1}
		return
	}
	st.queue = append(st.queue, &smsMT{req: e.req, done: e.done})
	u.nextMT()
}

func absentOutcome(diag uint32, retry time.Time) diameter.MTOutcome {
	return diameter.MTOutcome{Code: diameter.ErrorAbsentUser, Experimental: true, FailureCause: -1, Absent: int(diag), RetryAt: retry}
}

// reachableAt estimates when a UE in PSM next contacts the network.
func (u *UE) reachableAt() time.Time {
	if u.idleSince.IsZero() {
		return time.Time{}
	}
	return u.idleSince.Add(u.periodicTAU())
}

// nextMT starts delivering the next queued message, paging an idle UE.
func (u *UE) nextMT() {
	st := u.smsSt()
	if st.mt != nil || len(st.queue) == 0 {
		return
	}
	mt := st.queue[0]
	st.queue = st.queue[1:]
	st.mt = mt
	mt.ti, st.nextTI = st.nextTI, (st.nextTI+1)%maxCPTI
	mt.mr = st.nextMR
	st.nextMR++
	rp := &sms.RP{MTI: sms.RPDataN, MR: mt.mr, OA: sms.FromSCAddress(mt.req.SC), UserData: mt.req.TPDU}
	mt.cp = (&sms.CP{TI: mt.ti, Type: sms.CPData, RPDU: rp.Marshal()}).Marshal()
	limit := sec2(max(u.m.cfg.SMS.DeliveryTimeoutSec, 5))
	if mt.req.Timer > 0 && mt.req.Timer < limit {
		limit = mt.req.Timer
	}
	u.startTimer(tSMSMT, limit)
	if u.s1 != nil {
		u.sendMT()
		return
	}
	if u.paging == nil {
		u.startPaging("SMS", nil)
	}
}

func (u *UE) sendMT() {
	mt := u.sms.mt
	mt.sent = true
	u.sendSMSRaw(mt.cp)
	u.startTimer(tSMSCP, sec2(max(u.m.cfg.SMS.CPTimerSec, 1)))
}

// finishMT answers the SMS centre and moves to the next queued message.
func (u *UE) finishMT(o diameter.MTOutcome, detail string) {
	st := u.smsSt()
	mt := st.mt
	if mt == nil {
		return
	}
	st.mt = nil
	u.stopTimer(tSMSMT)
	if len(st.replies) == 0 {
		u.stopTimer(tSMSCP)
	}
	select {
	case mt.done <- o:
	default:
	}
	result := "delivered"
	if o.Code != diameter.Success || o.Experimental {
		result = "failed"
		if o.Code == diameter.ErrorAbsentUser {
			result, st.mnrf = "absent", true
		}
	}
	u.m.met.procs.With("sms-mt", result).Inc()
	u.m.event(u.IMSI, "sms-mt", result, detail)
	u.nextMT()
}

// smsConnected runs whenever the UE has a signalling connection again:
// pending deliveries go out and the HSS is alerted if the UE was absent.
func (u *UE) smsConnected() {
	if u.sms == nil {
		return
	}
	if mt := u.sms.mt; mt != nil && !mt.sent && u.s1 != nil {
		u.sendMT()
	}
	if u.sms.mnrf {
		if u.m.cfg.SMS.AlertServiceCentreOnReachable {
			u.alertReachableSMSC()
			return
		}
		u.sms.mnrf = false
		u.smsAlert(diameter.AlertUEPresent, nil)
	}
}

// alertReachableSMSC runs only after an absent result and a fresh signalling connection.
func (u *UE) alertReachableSMSC() {
	if !u.smsReg || u.sms.centreAlert != nil {
		return
	}
	target, ok := u.m.smsc.(smsCentreAlerter)
	if !ok {
		return
	}
	completion := &evSCAlertResult{}
	u.sms.mnrf = false
	u.sms.centreAlert = completion
	imsi, msisdn := u.IMSI, u.MSISDN
	sc := ident.EncodeTBCD(u.m.cfg.SMS.ServiceCentreAddress)
	go func() {
		ctx, cancel := context.WithTimeout(u.m.ctx, smsMOWait*time.Second)
		defer cancel()
		completion.err = target.AlertServiceCentre(ctx, imsi, msisdn, sc)
		u.post(completion)
	}()
}

func (u *UE) onSCAlertResult(result *evSCAlertResult) {
	if u.sms == nil || u.sms.centreAlert != result {
		return
	}
	u.sms.centreAlert = nil
	if result.err != nil {
		u.sms.mnrf = true // retry on the next reachability indication
		u.m.event(u.IMSI, "sms-alert", "failed", "SGd ALR")
		return
	}
	u.m.event(u.IMSI, "sms-alert", "success", "SGd ALA")
}

// smsAlert sends the HSS an S6a NOTIFY with Alert-Reason.
func (u *UE) smsAlert(reason uint32, done func(error)) {
	n, ok := u.m.s6a.(alertNotifier)
	if !ok {
		if done != nil {
			done(nil)
		}
		return
	}
	imsi, dest := u.IMSI, u.hssDestination()
	go func() {
		ctx, cancel := context.WithTimeout(u.m.ctx, 10*time.Second)
		defer cancel()
		err := n.NotifyAlert(ctx, imsi, reason, dest)
		if err != nil {
			u.m.log.Warn("S6a alert notify failed", "imsi", imsi, "reason", reason, "err", err)
		}
		if done != nil {
			done(err)
		}
	}()
	u.m.event(u.IMSI, "sms-alert", "sent", map[uint32]string{diameter.AlertUEPresent: "UE present", diameter.AlertUEMemoryAvailable: "memory available"}[reason])
}

// smsPagingFailed fails a delivery that waited for paging.
func (u *UE) smsPagingFailed() {
	if u.sms == nil || u.sms.mt == nil || u.sms.mt.sent {
		return
	}
	u.finishMT(absentOutcome(diameter.AbsentNoPagingResponse, time.Time{}), "no paging response")
	for u.sms.mt != nil && !u.sms.mt.sent && u.s1 == nil {
		u.finishMT(absentOutcome(diameter.AbsentNoPagingResponse, time.Time{}), "no paging response")
	}
}

// smsDetached fails everything pending when the UE detaches.
func (u *UE) smsDetached() {
	u.smsReg = false
	if u.sms == nil {
		return
	}
	for _, mt := range u.sms.queue {
		select {
		case mt.done <- absentOutcome(diameter.AbsentIMSIDetached, time.Time{}):
		default:
		}
	}
	u.sms.queue = nil
	if u.sms.mt != nil {
		u.finishMT(absentOutcome(diameter.AbsentIMSIDetached, time.Time{}), "UE detached")
	}
	u.sms.replies, u.sms.busy = map[uint8]*smsReply{}, map[uint8]bool{}
	u.sms.centreAlert = nil
	u.sms.mnrf = false
}

// onSMSTimer handles TC1M (CP retransmission) and the delivery limit.
func (u *UE) onSMSTimer(k timerKind) {
	st := u.sms
	if st == nil {
		return
	}
	if k == tSMSMT {
		if st.mt != nil {
			u.finishMT(absentOutcome(diameter.AbsentNoPagingResponse, time.Time{}), "delivery timed out")
		}
		return
	}
	again := false
	if mt := st.mt; mt != nil && mt.sent && !mt.cpAcked {
		if mt.tries < cpRetries && u.s1 != nil {
			mt.tries++
			u.sendSMSRaw(mt.cp)
			again = true
		} else {
			u.finishMT(diameter.MTOutcome{Code: diameter.ErrorSMDeliveryFailure, Experimental: true,
				FailureCause: int(diameter.SMFailEquipmentProtocolError), Absent: -1}, "no CP-ACK from the UE")
		}
	}
	for ti, r := range st.replies {
		if r.tries < cpRetries && u.s1 != nil {
			r.tries++
			u.sendSMSRaw(r.cp)
			again = true
		} else {
			delete(st.replies, ti)
		}
	}
	if again {
		u.startTimer(tSMSCP, sec2(max(u.m.cfg.SMS.CPTimerSec, 1)))
	}
}

// handleTFR serves an MT-Forward-Short-Message request from the SMS centre.
func (m *MME) handleTFR(id *diameter.Identity, c *diameter.Conn, req *diameter.Message) *diameter.Message {
	direct := m.cfg.SMS.DirectMTReplay
	if direct && !c.DirectMTOrigin(m.cfg.SMS.SMSCHost, m.cfg.SMS.SMSCRealm, req) {
		return diameter.AnswerFor(id, req, diameter.AppSGd, diameter.AuthorizationRejected, false)
	}
	r, err := diameter.ParseTFR(req)
	if err != nil {
		return diameter.AnswerFor(id, req, diameter.AppSGd, diameter.MissingAVP, false)
	}
	if direct {
		return m.directMT.answer(id, req, m.cfg.SMS.SMSCHost, r, m.deliverMT)
	}
	return diameter.AnswerTFR(id, req, m.deliverMT(r, false))
}

// directMTAbsent matches the serving SMSC's experimental result for an
// unknown recipient or a UE without a current SMS registration.
func directMTAbsent() diameter.MTOutcome {
	return diameter.MTOutcome{Code: diameter.ErrorAbsentUser, Experimental: true, FailureCause: -1, Absent: -1}
}

func (m *MME) deliverMT(r *diameter.MTRequest, direct bool) diameter.MTOutcome {
	u := m.ues.byIMSI(r.IMSI)
	if u == nil {
		if direct {
			return directMTAbsent()
		}
		return diameter.MTOutcome{Code: diameter.ErrorUserUnknown, Experimental: true, FailureCause: -1, Absent: -1}
	}
	done := make(chan diameter.MTOutcome, 1)
	u.post(&evMTSMS{req: r, done: done, direct: direct})
	wait := sec2(max(m.cfg.SMS.DeliveryTimeoutSec, 5)) + 5*time.Second
	select {
	case o := <-done:
		return o
	case <-time.After(wait):
		return absentOutcome(diameter.AbsentNoPagingResponse, time.Time{})
	}
}
