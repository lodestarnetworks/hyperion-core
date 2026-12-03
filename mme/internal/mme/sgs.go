package mme

// SGs towards MSC/VLRs (TS 29.118, TS 23.272): combined EPS/IMSI attach and
// tracking area update, CS fallback for mobile originating and terminating
// calls, SMS over SGs, and IMSI/EPS detach notifications.

import (
	"fmt"
	"time"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/nas"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
	"lodestarnetworks.co.uk/mme/internal/sgsap"
)

type vlrPeer struct {
	cfg   config.VLR
	lai   sgsap.LAI
	assoc *sgsap.Association
}

type evSGs struct {
	vlr *vlrPeer
	msg *sgsap.Message
}

type evSGsReset struct{ vlr *vlrPeer }

// sgsState is a UE's SGs association with a VLR.
type sgsState struct {
	vlr        *vlrPeer
	lai        sgsap.LAI
	tmsi       uint32
	hasTMSI    bool
	newTMSI    bool // allocated by the last location update, not yet confirmed
	associated bool
	pageSvc    uint8 // pending mobile terminating service (CS call or SMS)
	cli        []byte
	pendingDL  [][]byte // SMS for the UE while it is being paged
	alert      bool
}

// startSGs opens the associations to the configured VLRs.
func (m *MME) startSGs() {
	if !m.cfg.SGs.Enabled {
		return
	}
	m.mmeName = m.cfg.SGs.MMEName
	if m.mmeName == "" {
		m.mmeName = sgsap.MMEName(m.gummeis[0])
	}
	for _, vc := range m.cfg.SGs.VLRs {
		ip, port, err := vc.SCTPAddr()
		plmn, lac, err2 := config.ParseLAI(vc.LAI)
		if err != nil || err2 != nil {
			continue
		}
		v := &vlrPeer{cfg: vc, lai: sgsap.LAI{PLMN: plmn, LAC: lac}}
		v.assoc = &sgsap.Association{Name: vc.Name, Remote: ip, Port: port, Log: m.log}
		v.assoc.Handler = func(msg *sgsap.Message) { m.onSGs(v, msg) }
		m.vlrs = append(m.vlrs, v)
		go v.assoc.Run(m.ctx)
	}
}

// VLRState is a monitoring snapshot of an SGs association.
type VLRState struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	LAI     string `json:"lai"`
	Up      bool   `json:"up"`
	Tx      uint64 `json:"tx"`
	Rx      uint64 `json:"rx"`
}

// VLRStatus reports the SGs associations.
func (m *MME) VLRStatus() []VLRState {
	var out []VLRState
	for _, v := range m.vlrs {
		tx, rx := v.assoc.Counters()
		out = append(out, VLRState{Name: v.cfg.Name, Address: v.cfg.Address, LAI: v.lai.String(), Up: v.assoc.Up(), Tx: tx, Rx: rx})
	}
	return out
}

func (m *MME) vlrForTAI(t ident.TAI) *vlrPeer {
	for _, v := range m.vlrs {
		if config.InRanges(v.cfg.TACs, t.TAC) {
			return v
		}
	}
	return nil
}

func (m *MME) sgsSend(v *vlrPeer, msg *sgsap.Message) error {
	err := v.assoc.Send(msg)
	if err == nil {
		m.met.sgs.With("tx", sgsap.Name(msg.Type)).Inc()
	}
	return err
}

func (m *MME) onSGs(v *vlrPeer, msg *sgsap.Message) {
	m.met.sgs.With("rx", sgsap.Name(msg.Type)).Inc()
	switch msg.Type {
	case sgsap.ResetIndication:
		m.log.Warn("VLR reset: SGs associations marked for location update", "vlr", v.cfg.Name)
		for _, u := range m.ues.all() {
			u.post(&evSGsReset{vlr: v})
		}
		m.sgsSend(v, sgsap.New(sgsap.ResetAck).Add(sgsap.IEMMEName, sgsap.EncodeName(m.mmeName)))
		return
	case sgsap.ResetAck:
		return
	case sgsap.Status:
		c, _ := msg.U8(sgsap.IESGsCause)
		m.log.Warn("SGsAP status from VLR", "vlr", v.cfg.Name, "imsi", msg.IMSI(), "cause", c)
		return
	}
	imsi := msg.IMSI()
	u := m.ues.byIMSI(imsi)
	if u == nil {
		switch msg.Type {
		case sgsap.PagingRequest:
			m.sgsSend(v, sgsap.New(sgsap.PagingReject).Add(sgsap.IEIMSI, sgsap.EncodeIMSI(imsi)).
				Add(sgsap.IESGsCause, []byte{sgsap.CauseIMSIDetachedEPSNonEPS}))
		case sgsap.AlertRequest:
			m.sgsSend(v, sgsap.New(sgsap.AlertReject).Add(sgsap.IEIMSI, sgsap.EncodeIMSI(imsi)).
				Add(sgsap.IESGsCause, []byte{sgsap.CauseIMSIUnknown}))
		}
		return
	}
	u.post(&evSGs{vlr: v, msg: msg})
}

func (u *UE) sgsAssociated() bool { return u.sgs != nil && u.sgs.associated && u.sgs.vlr.assoc.Up() }

func (u *UE) sgsBase(t uint8) *sgsap.Message {
	return sgsap.New(t).Add(sgsap.IEIMSI, sgsap.EncodeIMSI(u.IMSI))
}

// sgsLocationUpdate registers the UE with the VLR for the current tracking
// area (TS 23.272 5.2). It returns whether CS services are available and,
// if not, the EMM cause for the accept message.
func (u *UE) sgsLocationUpdate(luType uint8) (bool, uint8, error) {
	m := u.m
	v := m.vlrForTAI(u.tai)
	if v == nil {
		return false, nas.EMMCSDomainNotAvailable, nil
	}
	if !v.assoc.Up() {
		return false, nas.EMMMSCNotReachable, nil
	}
	if u.sgs == nil || u.sgs.vlr != v {
		u.sgs = &sgsState{vlr: v}
	}
	req := u.sgsBase(sgsap.LocationUpdateRequest).Add(sgsap.IEMMEName, sgsap.EncodeName(m.mmeName)).
		Add(sgsap.IEEPSLUType, []byte{luType}).Add(sgsap.IELAI, v.lai.Bytes())
	if u.sgs.hasTMSI {
		req.Add(sgsap.IETMSIStatus, []byte{1})
	}
	if len(u.IMEISV) >= 16 {
		req.Add(sgsap.IEIMEISV, ident.EncodeTBCD(u.IMEISV))
	}
	req.Add(sgsap.IETAI, sgsap.TAI(u.tai)).Add(sgsap.IEECGI, sgsap.ECGI(u.ecgi))
	if err := m.sgsSend(v, req); err != nil {
		return false, nas.EMMMSCNotReachable, nil
	}
	ev, err := u.await(6*time.Second, func(ev event) bool {
		e, ok := ev.(*evSGs)
		return ok && (e.msg.Type == sgsap.LocationUpdateAccept || e.msg.Type == sgsap.LocationUpdateReject)
	})
	if err == errAbort || err == errNoS1 {
		return false, 0, err
	}
	if err != nil {
		m.event(u.IMSI, "sgs-location-update", "failure", "no answer from "+v.cfg.Name)
		return false, nas.EMMMSCNotReachable, nil
	}
	msg := ev.(*evSGs).msg
	if msg.Type == sgsap.LocationUpdateReject {
		u.sgs.associated = false
		c, _ := msg.U8(sgsap.IERejectCause)
		m.event(u.IMSI, "sgs-location-update", "reject", fmt.Sprintf("%s cause #%d", v.cfg.Name, c))
		switch c {
		case 2: // IMSI unknown in HLR
			return false, nas.EMMIMSIUnknownInHSS, nil
		case 17, 22: // network failure, congestion
			return false, nas.EMMMSCNotReachable, nil
		}
		return false, nas.EMMCSDomainNotAvailable, nil
	}
	if l, ok := sgsap.ParseLAI(msg.Get(sgsap.IELAI)); ok {
		u.sgs.lai = l
	} else {
		u.sgs.lai = v.lai
	}
	if mi := msg.Get(sgsap.IEMobileIdentity); mi != nil {
		if id, err := nas.DecodeMobileID(mi); err == nil && id.Type == 4 {
			u.sgs.tmsi, u.sgs.hasTMSI, u.sgs.newTMSI = id.TMSI, true, true
		}
	}
	u.sgs.associated = true
	m.event(u.IMSI, "sgs-location-update", "success", fmt.Sprintf("%s LAI %s", v.cfg.Name, u.sgs.lai))
	return true, 0, nil
}

// combinedUpdate handles the CS part of a combined attach or TAU: a
// location update with the VLR when the UE is not yet registered in the
// current location area (or asks for IMSI attach).
func (u *UE) combinedUpdate(imsiAttach bool) (bool, uint8, error) {
	if u.m.cfg.SMS.SGd() {
		return u.smsRegister()
	}
	if !u.m.cfg.SGs.Enabled {
		return false, uint8(u.m.cfg.NAS.CombinedAttachCause), nil
	}
	v := u.m.vlrForTAI(u.tai)
	if !imsiAttach && v != nil && u.sgsAssociated() && u.sgs.vlr == v && u.sgs.lai == v.lai {
		return true, 0, nil
	}
	t := sgsap.LUNormal
	if imsiAttach || !u.sgsAssociated() {
		t = sgsap.LUIMSIAttach
	}
	return u.sgsLocationUpdate(t)
}

// addCSResult marks an accept as combined (EPS and CS) with the LAI and any
// new TMSI.
func (u *UE) addCSResult(m *nas.Message) {
	if u.m.cfg.SMS.SGd() {
		u.addSMSOnlyResult(m)
		return
	}
	m.Set(nas.FLAI, u.sgs.lai.Bytes())
	if u.sgs.newTMSI {
		m.Set(nas.FMSIdentity, nas.EncodeMobileIDTMSI(u.sgs.tmsi))
	}
	if u.m.cfg.SGs.SMSOnly {
		m.SetU8(nas.FAddUpdateResult, 2)
	}
}

// sgsTMSIComplete confirms a TMSI the UE acknowledged with ATTACH or TAU
// COMPLETE.
func (u *UE) sgsTMSIComplete() {
	if u.sgs == nil || !u.sgs.newTMSI {
		return
	}
	u.sgs.newTMSI = false
	u.m.sgsSend(u.sgs.vlr, u.sgsBase(sgsap.TMSIReallocComplete))
}

// sgsDetach tells the VLR the UE detached (eps true: from EPS services).
func (u *UE) sgsDetach(eps bool, kind uint8) {
	u.smsDetached()
	if u.sgs == nil || !u.sgs.associated {
		return
	}
	u.sgs.associated = false
	if eps {
		u.m.sgsSend(u.sgs.vlr, u.sgsBase(sgsap.EPSDetachIndication).Add(sgsap.IEMMEName, sgsap.EncodeName(u.m.mmeName)).
			Add(sgsap.IEIMSIDetachEPS, []byte{kind}))
		return
	}
	u.m.sgsSend(u.sgs.vlr, u.sgsBase(sgsap.IMSIDetachIndication).Add(sgsap.IEMMEName, sgsap.EncodeName(u.m.mmeName)).
		Add(sgsap.IEIMSIDetachNonEPS, []byte{kind}))
}

// sgsServiceRequest tells the VLR the UE answered paging (or is connected).
func (u *UE) sgsServiceRequest(svc uint8) {
	mode := byte(0)
	if u.ecm == ecmConnected {
		mode = 1
	}
	req := u.sgsBase(sgsap.ServiceRequest).Add(sgsap.IEServiceIndicator, []byte{svc})
	if len(u.IMEISV) >= 16 {
		req.Add(sgsap.IEIMEISV, ident.EncodeTBCD(u.IMEISV))
	}
	tz := u.timeZoneIE()
	req.Add(sgsap.IEUETimeZone, tz.Data[:1]).Add(sgsap.IETAI, sgsap.TAI(u.tai)).Add(sgsap.IEECGI, sgsap.ECGI(u.ecgi)).
		Add(sgsap.IEUEEMMMode, []byte{mode})
	u.m.sgsSend(u.sgs.vlr, req)
}

func (u *UE) onSGs(e *evSGs) {
	if u.sgs == nil {
		u.sgs = &sgsState{vlr: e.vlr}
	}
	msg := e.msg
	switch msg.Type {
	case sgsap.PagingRequest:
		u.onSGsPaging(e)
	case sgsap.DownlinkUnitdata:
		nc := msg.Get(sgsap.IENASContainer)
		if nc == nil {
			return
		}
		if u.s1 != nil {
			u.sendNAS(nas.NewEMM(nas.DLNASTransport).Set(nas.FNASContainer, nc))
			return
		}
		u.sgs.pendingDL = append(u.sgs.pendingDL, nc)
		if u.paging == nil && u.emm == emmRegistered {
			u.sgs.pageSvc = sgsap.ServiceSMS
			u.startPaging("SMS", nil)
		}
	case sgsap.AlertRequest:
		u.m.sgsSend(e.vlr, u.sgsBase(sgsap.AlertAck))
		u.sgs.alert = true
		if u.ecm == ecmConnected {
			u.sgsActivity()
		}
	case sgsap.ServiceAbortRequest:
		if u.sgs.pageSvc == sgsap.ServiceCS {
			u.sgs.pageSvc = 0
		}
	case sgsap.ReleaseRequest, sgsap.MMInformationRequest, sgsap.EPSDetachAck, sgsap.IMSIDetachAck,
		sgsap.LocationUpdateAccept, sgsap.LocationUpdateReject:
	default:
		u.m.log.Debug("unhandled SGsAP message", "imsi", u.IMSI, "msg", sgsap.Name(msg.Type))
	}
}

func (u *UE) sgsActivity() {
	if u.sgs != nil && u.sgs.alert {
		u.sgs.alert = false
		u.m.sgsSend(u.sgs.vlr, u.sgsBase(sgsap.UEActivityIndication))
	}
}

// onSGsPaging handles mobile terminating CS calls and SMS (TS 23.272 7.2, 8.2).
func (u *UE) onSGsPaging(e *evSGs) {
	m, msg := u.m, e.msg
	svc, _ := msg.U8(sgsap.IEServiceIndicator)
	if u.emm != emmRegistered || !u.sgs.associated {
		cause := sgsap.CauseIMSIDetachedNonEPS
		if u.emm != emmRegistered {
			cause = sgsap.CauseIMSIDetachedEPSNonEPS
		}
		m.sgsSend(e.vlr, u.sgsBase(sgsap.PagingReject).Add(sgsap.IESGsCause, []byte{cause}))
		return
	}
	if svc == sgsap.ServiceCS && m.cfg.SGs.SMSOnly {
		m.sgsSend(e.vlr, u.sgsBase(sgsap.PagingReject).Add(sgsap.IESGsCause, []byte{sgsap.CauseIncompatibleState}))
		return
	}
	u.sgs.vlr, u.sgs.pageSvc, u.sgs.cli = e.vlr, svc, msg.Get(sgsap.IECLI)
	if u.ecm == ecmConnected {
		if svc == sgsap.ServiceSMS {
			u.sgs.pageSvc = 0
			u.sgsServiceRequest(sgsap.ServiceSMS)
			return
		}
		pid := uint8(0) // IMSI
		if msg.Get(sgsap.IETMSI) != nil {
			pid = 1
		}
		n := nas.NewEMM(nas.CSServiceNotification).SetU8(nas.FPagingIdentity, pid)
		if len(u.sgs.cli) > 0 {
			n.Set(nas.FCLI, u.sgs.cli)
		}
		u.sendNAS(n)
		m.event(u.IMSI, "csfb", "notification", "CS call for a connected UE")
		return
	}
	if u.paging == nil {
		u.startPaging(map[uint8]string{sgsap.ServiceCS: "CS call", sgsap.ServiceSMS: "SMS"}[svc], nil)
		u.paging.cs = svc == sgsap.ServiceCS
	}
}

// sgsConnected runs when a paged UE connects with a SERVICE REQUEST.
func (u *UE) sgsConnected() {
	if u.sgs == nil {
		return
	}
	if u.sgs.pageSvc == sgsap.ServiceSMS {
		u.sgs.pageSvc = 0
		u.sgsServiceRequest(sgsap.ServiceSMS)
	}
	for _, nc := range u.sgs.pendingDL {
		u.sendNAS(nas.NewEMM(nas.DLNASTransport).Set(nas.FNASContainer, nc))
	}
	u.sgs.pendingDL = nil
	u.sgsActivity()
}

// sgsPagingFailed reports an unreachable UE to the VLR.
func (u *UE) sgsPagingFailed() {
	if u.sgs == nil || u.sgs.pageSvc == 0 {
		return
	}
	u.sgs.pageSvc, u.sgs.pendingDL = 0, nil
	u.m.sgsSend(u.sgs.vlr, u.sgsBase(sgsap.UEUnreachable).Add(sgsap.IESGsCause, []byte{sgsap.CauseUEUnreachable}))
}

// uplinkSMS relays an SMS (UPLINK NAS TRANSPORT) to the VLR.
func (u *UE) uplinkSMS(e *evNAS) {
	nc := e.msg.Get(nas.FNASContainer)
	if !u.sgsAssociated() || nc == nil {
		u.m.log.Info("uplink NAS transport dropped: no SGs association", "imsi", u.IMSI)
		return
	}
	req := u.sgsBase(sgsap.UplinkUnitdata).Add(sgsap.IENASContainer, nc)
	if len(u.IMEISV) >= 16 {
		req.Add(sgsap.IEIMEISV, ident.EncodeTBCD(u.IMEISV))
	}
	req.Add(sgsap.IETAI, sgsap.TAI(u.tai)).Add(sgsap.IEECGI, sgsap.ECGI(u.ecgi))
	u.m.sgsSend(u.sgs.vlr, req)
	u.sgsActivity()
}

// csFallback moves the UE to the CS domain (TS 23.272 6.3, 7.3): an
// INITIAL CONTEXT SETUP with the CS fallback indicator for an idle UE, or a
// UE CONTEXT MODIFICATION for a connected one.
func (u *UE) csFallback(e *evNAS, st uint8) {
	m := u.m
	if st == 1 {
		resp, _ := e.msg.U8(nas.FCSFBResponse)
		if resp&7 != 1 {
			m.sgsSend(u.sgs.vlr, u.sgsBase(sgsap.PagingReject).Add(sgsap.IESGsCause, []byte{sgsap.CauseMTCSFBRejected}))
			u.sgs.pageSvc = 0
			m.event(u.IMSI, "csfb", "rejected", "by the user")
			if e.initial {
				u.deriveKeNB(e.count)
				if err := u.setupUserPlane(); err != nil {
					u.abortProcedure("extended-service-request", err)
					return
				}
				u.onConnected()
			}
			return
		}
		u.sgsServiceRequest(sgsap.ServiceCS)
	}
	u.sgs.pageSvc = 0
	kind := map[uint8]string{0: "mobile originating", 1: "mobile terminating", 2: "emergency"}[st]
	if e.initial {
		u.deriveKeNB(e.count)
		u.csfb = true
		err := u.setupUserPlane()
		u.csfb = false
		if err != nil {
			u.abortProcedure("csfb", err)
			return
		}
		u.onConnected()
	} else {
		lai := s1ap.EncLAI(u.sgs.lai.PLMN, u.sgs.lai.LAC)
		u.sendS1(s1ap.UEContextModificationRequest(u.s1.mmeID, u.s1.enbID, true, 0, 0, lai))
		ev, err := u.await(5*time.Second, func(ev event) bool {
			return u.matchS1(s1ap.Successful, s1ap.ProcUEContextModification)(ev) ||
				u.matchS1(s1ap.Unsuccessful, s1ap.ProcUEContextModification)(ev)
		})
		if err != nil || ev.(*evS1).pdu.Type == s1ap.Unsuccessful {
			m.event(u.IMSI, "csfb", "failure", kind+": eNB did not accept the CS fallback request")
			return
		}
	}
	m.met.procs.With("csfb", "success").Inc()
	m.event(u.IMSI, "csfb", "success", kind)
}
