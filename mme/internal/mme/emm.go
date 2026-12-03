package mme

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/rand/v2"
	"strconv"
	"time"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/nas"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
	"lodestarnetworks.co.uk/mme/internal/sec"
	"lodestarnetworks.co.uk/mme/internal/sgsap"
)

// procErr is a procedure failure with the NAS cause to send (0 = release only).
type procErr struct {
	emm uint8
	esm uint8
	msg string

	apnCongested bool // a gateway reported APN congestion: reject with T3396
}

func (e *procErr) Error() string { return e.msg }

func failf(emm uint8, f string, a ...any) error { return &procErr{emm: emm, msg: fmt.Sprintf(f, a...)} }

var causeNASNormal = s1ap.Cause{Group: s1ap.CauseNAS, Value: s1ap.NASNormalRelease}
var causeNASDetach = s1ap.Cause{Group: s1ap.CauseNAS, Value: s1ap.NASDetach}
var causeNASUnspec = s1ap.Cause{Group: s1ap.CauseNAS, Value: s1ap.NASUnspecified}

func (u *UE) handle(ev event) {
	switch e := ev.(type) {
	case *evNAS:
		if e.initial {
			u.onInitialNAS(e)
		} else {
			u.onUplinkNAS(e)
		}
	case *evS1:
		u.onS1(e)
	case *evS1Lost:
		u.onS1Lost(e)
	case *evS11:
		u.onS11(e)
	case *evTimer:
		u.onTimer(e)
	case *evReplicate:
		u.replicate(true)
	case *evMTSMS:
		u.onMTSMS(e)
	case *evNIDD:
		u.onNIDD(e)
	case *evS3Suspend:
		u.onS3SuspendNotification(e)
	case *evLocate:
		u.onLocate(e)
	case *evLCSAP:
		u.onLCSAP(e)
	case *evMOResult:
		u.onMOResult(e)
	case *evSCAlertResult:
		u.onSCAlertResult(e)
	case *evSMMAResult:
		u.onSMMAResult(e)
	case *evAdmin:
		u.onAdmin(e)
	case *evCancelLocation:
		u.onCancelLocation(e)
	case *evGatewayFailure:
		u.onGatewayFailure(e)
	case *evReplaced:
		u.onReplaced(e)
	case *evRelocation:
		u.relocateIn(e)
	case *evSGs:
		u.onSGs(e)
	case *evSGsReset:
		if u.sgs != nil && u.sgs.vlr == e.vlr {
			u.sgs.associated = false
		}
	case *evCPData:
		u.onCPData(e)
	}
}

func (u *UE) onInitialNAS(e *evNAS) {
	u.clearSuspend()
	u.bindS1(e)
	u.decode(e)
	if e.msg == nil {
		u.m.log.Warn("undecodable initial NAS message", "err", e.err, "enb", e.enb.label())
		u.releaseS1(causeNASUnspec)
		return
	}
	switch e.msg.Type {
	case nas.ServiceRequestShort:
		u.serviceRequest(e)
	case nas.AttachRequest:
		u.attach(e)
	case nas.TAURequest:
		u.tau(e)
	case nas.DetachRequest:
		u.ueDetach(e)
	case nas.ExtServiceRequest:
		u.extendedServiceRequest(e)
	case nas.CPServiceRequest:
		u.cpServiceRequest(e)
	default:
		u.m.log.Warn("unexpected initial NAS message", "msg", e.msg.Name(), "imsi", u.IMSI)
		u.releaseS1(causeNASUnspec)
	}
}

func (u *UE) onUplinkNAS(e *evNAS) {
	if u.s1 == nil || e.mmeID != u.s1.mmeID {
		return
	}
	if e.hasTAI {
		u.tai, u.ecgi = e.tai, e.ecgi
	}
	u.lastSeen = time.Now()
	u.decode(e)
	if e.msg == nil {
		u.m.log.Warn("undecodable uplink NAS", "imsi", u.IMSI, "err", e.err)
		return
	}
	if !e.integrity && u.sec != nil && u.sec.Active {
		switch e.msg.Type {
		case nas.AttachRequest, nas.DetachRequest, nas.TAURequest, nas.AuthResponse, nas.AuthFailure,
			nas.IdentityResponse, nas.SecurityModeReject:
		default:
			u.m.log.Warn("discarding unprotected NAS message", "imsi", u.IMSI, "msg", e.msg.Name())
			return
		}
	}
	if e.msg.PD == nas.PDESM {
		u.onESM(e)
		return
	}
	switch e.msg.Type {
	case nas.AttachRequest:
		u.attach(e)
	case nas.TAURequest:
		u.tau(e)
	case nas.DetachRequest:
		u.ueDetach(e)
	case nas.ExtServiceRequest:
		u.extendedServiceRequest(e)
	case nas.EMMStatus:
		c, _ := e.msg.U8(nas.FEMMCause)
		u.m.log.Info("EMM status from UE", "imsi", u.IMSI, "cause", c)
	case nas.ULGenericNASTransport:
		u.onUplinkGeneric(e)
	case nas.ULNASTransport:
		if u.m.cfg.SMS.SGd() {
			u.smsUplink(e)
		} else {
			u.uplinkSMS(e)
		}
	default:
		u.m.log.Debug("unsolicited NAS message", "imsi", u.IMSI, "msg", e.msg.Name())
	}
}

// ---- identity, authentication, security ----

func (u *UE) adoptIMSI(imsi string) {
	if u.IMSI == imsi {
		return
	}
	if old := u.m.ues.setIMSI(u, imsi); old != nil {
		old.post(&evReplaced{})
	}
	u.IMSI = imsi
}

func (u *UE) identify(typ uint8) (string, error) {
	req := nas.NewEMM(nas.IdentityRequest).SetU8(nas.FIDType, typ).SetU8(nas.FSpare, 0)
	e, err := u.transact(req, sec2(u.m.cfg.NAS.T3470Sec), 4, nas.IdentityResponse)
	if err != nil {
		return "", err
	}
	id, err := nas.DecodeMobileID(e.msg.Get(nas.FMobileID))
	if err != nil || id.Type != typ || id.Digits == "" {
		return "", failf(nas.EMMInvalidMandatoryInfo, "identity response did not carry the requested identity")
	}
	return id.Digits, nil
}

func (u *UE) hssDestination() diameter.Destination {
	if u.op == nil {
		return diameter.Destination{Realm: u.m.res.OriginRealm}
	}
	return diameter.Destination{Realm: u.op.cfg.Realm(), Host: u.op.cfg.HSSHost}
}

func (u *UE) s6aContext() (context.Context, context.CancelFunc) {
	return u.diameterContext(u.m.cfg.Diameter.RequestTimeoutMs)
}

func (u *UE) diameterContext(timeoutMs int) (context.Context, context.CancelFunc) {
	d := time.Duration(timeoutMs) * time.Millisecond
	if d <= 0 {
		d = 3 * time.Second
	}
	return context.WithTimeout(u.m.ctx, d)
}

func emmCauseFor(err error) uint8 {
	var re *diameter.ResultError
	if errors.As(err, &re) {
		switch re.Code {
		case diameter.ErrorUserUnknown:
			return nas.EMMEPSAndNonEPSNotAllowed
		case diameter.ErrorUnknownEPSSubscription, diameter.ErrorRATNotAllowed, diameter.AuthorizationRejected:
			return nas.EMMNoSuitableCellsInTA
		case diameter.ErrorRoamingNotAllowed:
			return nas.EMMPLMNNotAllowed
		}
	}
	return nas.EMMNetworkFailure
}

func (u *UE) fetchVector(resync []byte) (*diameter.EUTRANVector, error) {
	if u.m.s6a == nil {
		return nil, errors.New("S6a not available")
	}
	ctx, cancel := u.s6aContext()
	defer cancel()
	t0 := time.Now()
	vecs, err := u.m.s6a.AuthenticationInformation(ctx, u.IMSI, u.tai.PLMN, 1, resync, u.hssDestination())
	u.m.met.s6aLat.Since(t0, "AIR")
	if err != nil {
		return nil, &procErr{emm: emmCauseFor(err), msg: "authentication information: " + err.Error()}
	}
	return &vecs[0], nil
}

// authenticate runs EPS AKA (TS 33.401 6.1) including SQN re-synchronisation.
func (u *UE) authenticate() error {
	vec, err := u.fetchVector(nil)
	if err != nil {
		return err
	}
	ksi := (u.ksi + 1) % 7
	for resyncs := 0; resyncs < 3; {
		req := nas.NewEMM(nas.AuthRequest).SetU8(nas.FNASKSI, ksi).SetU8(nas.FSpare, 0).
			Set(nas.FRAND, vec.RAND).Set(nas.FAUTN, vec.AUTN)
		e, err := u.transact(req, sec2(u.m.cfg.NAS.T3460Sec), 4, nas.AuthResponse, nas.AuthFailure)
		if err != nil {
			return err
		}
		if e.msg.Type == nas.AuthResponse {
			res := e.msg.Get(nas.FRES)
			if len(res) != len(vec.XRES) || subtle.ConstantTimeCompare(res, vec.XRES) != 1 {
				u.sendNAS(nas.NewEMM(nas.AuthReject))
				u.m.met.causes.With("authentication", "res-mismatch").Inc()
				return &procErr{msg: "authentication failed: RES mismatch"}
			}
			u.ksi = ksi
			u.newSec = &nas.SecurityContext{KSI: ksi, KASME: vec.KASME}
			return nil
		}
		cause, _ := e.msg.U8(nas.FEMMCause)
		if cause == nas.EMMSynchFailure {
			auts := e.msg.Get(nas.FAUTS)
			if len(auts) != 14 {
				return &procErr{msg: "synch failure without valid AUTS"}
			}
			u.m.log.Info("SQN re-synchronisation", "imsi", u.IMSI)
			if vec, err = u.fetchVector(append(append([]byte{}, vec.RAND...), auts...)); err != nil {
				return err
			}
			resyncs++
			continue
		}
		u.m.met.causes.With("authentication", strconv.Itoa(int(cause))).Inc()
		return &procErr{msg: fmt.Sprintf("UE rejected network authentication (EMM cause #%d)", cause)}
	}
	return &procErr{emm: nas.EMMSynchFailure, msg: "repeated SQN synchronisation failures"}
}

func (m *MME) selectAlgorithms(cap []byte) (eia, eea uint8, ok bool) {
	if len(cap) < 2 {
		return 0, 0, false
	}
	for _, a := range m.cfg.NAS.Integrity {
		if id, good := config.AlgID(a); good && id != 0 && cap[1]&(0x80>>id) != 0 {
			eia, ok = id, true
			break
		}
	}
	for _, a := range m.cfg.NAS.Ciphering {
		if id, good := config.AlgID(a); good && (id == 0 || cap[0]&(0x80>>id) != 0) {
			eea = id
			break
		}
	}
	return
}

func (u *UE) replayedCaps() []byte {
	c := u.ueNetCap
	out := []byte{0, 0}
	copy(out, c)
	if len(c) >= 4 {
		out = append(out, c[2], c[3]&0x7f)
	}
	if len(u.msNetCap) >= 2 {
		if gea := (u.msNetCap[0]>>7)<<6 | (u.msNetCap[1]>>1)&0x3f; gea != 0 {
			if len(out) == 2 {
				out = append(out, 0, 0)
			}
			out = append(out, gea)
		}
	}
	return out
}

// securityMode runs the NAS security mode control procedure and derives K_eNB.
func (u *UE) securityMode() error {
	ctx := u.newSec
	if ctx == nil {
		return errors.New("no fresh security context")
	}
	eia, eea, ok := u.m.selectAlgorithms(u.ueNetCap)
	if !ok {
		return failf(nas.EMMUESecurityCapMismatch, "no common NAS integrity algorithm")
	}
	ctx.IntAlg, ctx.EncAlg = eia, eea
	ctx.DeriveKeys()
	cmd := nas.NewEMM(nas.SecurityModeCommand).SetU8(nas.FSelectedAlgs, eea<<4|eia).
		SetU8(nas.FNASKSI, ctx.KSI).SetU8(nas.FSpare, 0).Set(nas.FReplayedUESecCap, u.replayedCaps())
	if u.m.cfg.NAS.RequestIMEISV {
		cmd.SetU8(nas.FIMEISVRequest, 1)
	}
	if len(u.nrSecCap) > 0 {
		cmd.Set(nas.FReplayedUEAddSec, u.nrSecCap)
	}
	plain := cmd.MustEncode(true)
	for attempt := 0; attempt < 5; attempt++ {
		pdu, err := ctx.Seal(plain, nas.SHTIntegrityNew, sec.Downlink)
		if err != nil {
			return err
		}
		u.m.met.nas.With("tx", cmd.Name()).Inc()
		if err := u.sendS1(s1ap.DownlinkNASTransport(u.s1.mmeID, u.s1.enbID, pdu)); err != nil {
			return err
		}
		e, err := u.awaitNAS(sec2(u.m.cfg.NAS.T3460Sec), nas.SecurityModeComplete, nas.SecurityModeReject)
		if err == errTimeout {
			continue
		}
		if err != nil {
			return err
		}
		if e.msg.Type == nas.SecurityModeReject {
			u.newSec = nil
			c, _ := e.msg.U8(nas.FEMMCause)
			return &procErr{msg: fmt.Sprintf("security mode rejected by UE (cause #%d)", c)}
		}
		if !e.integrity {
			return &procErr{msg: "security mode complete failed integrity check"}
		}
		if b := e.msg.Get(nas.FIMEISV); b != nil {
			if id, err := nas.DecodeMobileID(b); err == nil && id.Digits != "" {
				u.IMEISV = id.Digits
			}
		}
		ctx.Active = true
		u.sec, u.newSec = ctx, nil
		u.deriveKeNB(e.count)
		return nil
	}
	return errTimeout
}

func (u *UE) deriveKeNB(ulCount uint32) {
	u.kenb = sec.KeNB(u.sec.KASME, ulCount)
	u.nh = sec.NH(u.sec.KASME, u.kenb)
	u.ncc = 1
}

func (u *UE) nextHop() (uint8, []byte) {
	ncc, nh := u.ncc, u.nh
	u.nh = sec.NH(u.sec.KASME, u.nh)
	u.ncc = (u.ncc + 1) % 8
	return ncc, nh
}

func (u *UE) updateLocation(initial, emergency bool) error {
	registerEPS := u.m.cfg.SMS.SGd() && u.m.cfg.SMS.SubscribeEPSOnlyAttach
	if registerEPS {
		// A new ULR invalidates any previous SMS registration until the HSS answers.
		u.smsReg = false
	}
	if u.m.s6a == nil {
		return errors.New("S6a not available")
	}
	ctx, cancel := u.s6aContext()
	defer cancel()
	flags := diameter.ULRS6aIndicator
	if initial {
		flags |= diameter.ULRInitialAttach
	}
	if v := u.m.cfg.Diameter.ULRFlags; v != nil {
		flags = *v
	}
	if registerEPS && !emergency {
		const smsOnlyIndication = 1 << 7
		flags |= smsOnlyIndication
	}
	t0 := time.Now()
	sub, err := u.m.s6a.UpdateLocation(ctx, u.IMSI, u.tai.PLMN, flags, u.IMEISV, u.hssDestination())
	u.m.met.s6aLat.Since(t0, "ULR")
	if err != nil {
		return &procErr{emm: emmCauseFor(err), msg: "update location: " + err.Error()}
	}
	if sub.Status != 0 {
		return failf(nas.EMMEPSAndNonEPSNotAllowed, "subscriber barred (Subscriber-Status %d)", sub.Status)
	}
	if sub.NetworkAccessMode == 1 {
		return failf(nas.EMMEPSNotAllowed, "subscription is circuit-switched only")
	}
	u.sub, u.MSISDN = sub, sub.MSISDN
	if registerEPS && !emergency {
		u.smsReg = sub.SMSRegistered
	}
	return nil
}

// ---- helpers for accepts ----

func (u *UE) servingPLMN() ident.PLMN {
	if u.m.operatorForPLMN(u.tai.PLMN) != nil {
		return u.tai.PLMN
	}
	if u.op != nil {
		return u.op.plmn
	}
	return u.m.ops[0].plmn
}

func (u *UE) allocGUTI() {
	g := ident.GUTI{GUMMEI: ident.GUMMEI{PLMN: u.servingPLMN(), MMEGI: u.m.cfg.MME.GroupID, MMEC: u.m.cfg.MME.Code}}
	for {
		mt := 0xc0000000 | rand.Uint32()&0x3fffffff
		if u.m.ues.setMTMSI(u, u.guti.MTMSI, mt, u.hasGUTI) {
			g.MTMSI = mt
			break
		}
	}
	u.guti, u.hasGUTI = g, true
}

func (u *UE) buildTAIList() []ident.TAI {
	limit := u.m.cfg.NAS.TAIListSize
	if limit <= 0 || limit > 16 {
		limit = 16
	}
	list := []ident.TAI{u.tai}
	if u.s1 != nil {
		e := u.s1.enb
		e.mu.RLock()
		for _, ta := range e.tas {
			for _, p := range ta.PLMNs {
				t := ident.TAI{PLMN: p, TAC: ta.TAC}
				if p == u.tai.PLMN && t != u.tai && len(list) < limit && u.m.servesTAI(t) {
					list = append(list, t)
				}
			}
		}
		e.mu.RUnlock()
	}
	return list
}

func (u *UE) inTAIList(t ident.TAI) bool {
	for _, x := range u.taiList {
		if x == t {
			return true
		}
	}
	return false
}

func (u *UE) featureSupport() []byte {
	var f uint8
	if u.op != nil && u.op.cfg.IMSVoPS {
		f |= nas.NFIMSVoPS
	}
	if u.op != nil && u.op.cfg.Emergency.Enabled {
		f |= nas.NFEMCBS
	}
	if u.m.cfg.CIoT.ControlPlane {
		f |= 0x80 // CP CIoT
	}
	if u.m.cfg.CIoT.AttachWithoutPDN {
		f |= 0x40 // EMM-REGISTERED without PDN connectivity
	}
	if u.m.cfg.LCS.Enabled {
		f |= 0x04 // EPC-LCS: location services via the EPC
	}
	if u.m.cfg.CIoT.UserPlane {
		return []byte{f, 0x03} // UP CIoT and S1-U data
	}
	return []byte{f}
}

// addCommonAcceptIEs adds the IEs shared by ATTACH and TAU ACCEPT; csCause
// is the EMM cause explaining why a combined request got EPS service only.
func (u *UE) addCommonAcceptIEs(m *nas.Message, csCause uint8) {
	cfg := u.m.cfg.NAS
	if csCause > 0 {
		m.SetU8(nas.FEMMCause, csCause)
	}
	m.SetU8(nas.FT3402, nas.GPRSTimer(time.Duration(cfg.T3402Min)*time.Minute))
	if u.op != nil && len(u.op.equivalent) > 0 {
		var eq []byte
		for _, p := range u.op.equivalent {
			eq = append(eq, p[:]...)
		}
		m.Set(nas.FEquivPLMNs, eq)
	}
	if u.op != nil && len(u.op.cfg.EmergencyNumbers) > 0 {
		m.Set(nas.FEmergencyNumList, nas.EncodeEmergencyNumbers(u.op.cfg.EmergencyNumbers))
	}
	m.Set(nas.FEPSNetFeatSupport, u.featureSupport())
}

func (u *UE) s1SecCaps() s1ap.UESecCaps {
	var c s1ap.UESecCaps
	if len(u.ueNetCap) >= 2 {
		c.EEA = uint16(u.ueNetCap[0]<<1) << 8
		c.EIA = uint16(u.ueNetCap[1]<<1) << 8
	}
	return c
}

// ueAMBR returns UE-AMBR in bit/s: min(subscribed, sum of APN-AMBRs) (TS 23.401 4.7.3).
func (u *UE) ueAMBR() (dl, ul uint64) {
	if u.sub != nil {
		dl, ul = u.sub.AMBRDL, u.sub.AMBRUL
	}
	var sdl, sul uint64
	for _, p := range u.pdns {
		sdl += uint64(p.AMBRDL) * 1000
		sul += uint64(p.AMBRUL) * 1000
	}
	if sdl > 0 && (dl == 0 || sdl < dl) {
		dl = sdl
	}
	if sul > 0 && (ul == 0 || sul < ul) {
		ul = sul
	}
	if u.op != nil {
		if c := u.op.cfg.AMBRCapDL; c > 0 && dl > c {
			dl = c
		}
		if c := u.op.cfg.AMBRCapUL; c > 0 && ul > c {
			ul = c
		}
	}
	if dl == 0 {
		dl = 100_000_000
	}
	if ul == 0 {
		ul = 50_000_000
	}
	return
}

func (u *UE) icsRequest(erabs []s1ap.ERAB) *s1ap.PDU {
	dl, ul := u.ueAMBR()
	plmn := u.servingPLMN()
	var eq []ident.PLMN
	if u.op != nil {
		eq = u.op.equivalent
	}
	return s1ap.InitialContextSetupRequest(s1ap.ICSRequest{MMEUEID: u.s1.mmeID, ENBUEID: u.s1.enbID,
		AMBRDL: dl, AMBRUL: ul, ERABs: erabs, SecCaps: u.s1SecCaps(), KeNB: u.kenb, RadioCapability: u.radioCap,
		ServingPLMN: &plmn, EquivalentPLMNs: eq, NRSecCaps: u.nrSecCaps(), NRRestricted: u.nrRestricted(), CSFallback: u.csfb, UPCIoT: u.upCIoT})
}

func (u *UE) matchICS(ev event) bool {
	e, ok := ev.(*evS1)
	if !ok || e.pdu.Code != s1ap.ProcInitialContextSetup || e.pdu.Type == s1ap.Initiating || u.s1 == nil {
		return false
	}
	id, _ := e.pdu.MMEUEID()
	return id == u.s1.mmeID
}

// applySetupResults records eNB F-TEIDs from an ICS/E-RAB setup response.
func (u *UE) applySetupResults(list []s1ap.ERAB) {
	for _, r := range list {
		if _, b := u.bearer(r.ID); b != nil {
			ip := ident.IPFromBytes(r.Addr)
			f := gtpv2.FTEID{Interface: gtpv2.IfS1UeNB, TEID: r.TEID}
			if ip.To4() != nil {
				f.IPv4 = ip
			} else {
				f.IPv6 = ip
			}
			b.ENBU = &f
		}
	}
}

func (u *UE) erab(b *Bearer, nasPDU []byte) s1ap.ERAB {
	return s1ap.ERAB{ID: b.EBI, QoS: s1QoS(b.QoS), Addr: ident.IPBytes(b.SGWU.IP()), TEID: b.SGWU.TEID, NAS: nasPDU}
}

func s1QoS(q gtpv2.BearerQoS) *s1ap.QoS {
	out := &s1ap.QoS{QCI: q.QCI, PL: q.PL, PCI: !q.PCI, PVI: !q.PVI}
	if nas.IsGBR(q.QCI) {
		out.GBR = &s1ap.GBR{MBRDL: q.MBRDL * 1000, MBRUL: q.MBRUL * 1000, GBRDL: q.GBRDL * 1000, GBRUL: q.GBRUL * 1000}
	}
	return out
}

// setupUserPlane sends an INITIAL CONTEXT SETUP for all bearers and updates
// the SGW with the eNB tunnel endpoints.
func (u *UE) setupUserPlane() error {
	var erabs []s1ap.ERAB
	for _, b := range u.allBearers() {
		erabs = append(erabs, u.erab(b, nil))
	}
	if err := u.sendS1(u.icsRequest(erabs)); err != nil {
		return err
	}
	ev, err := u.await(10*time.Second, u.matchICS)
	if err != nil {
		return err
	}
	p := ev.(*evS1).pdu
	if p.Type == s1ap.Unsuccessful {
		c, _ := p.CauseIE()
		return fmt.Errorf("initial context setup failure: %s", c)
	}
	ok, _ := s1ap.DecERABList(p.Get(s1ap.IDERABSetupListCtxtSURes), s1ap.KindSetupRes)
	u.applySetupResults(ok)
	return u.modifyBearers(u.allBearers(), false)
}

func (u *UE) holdAndRelease(c s1ap.Cause) {
	time.Sleep(50 * time.Millisecond)
	u.releaseS1(c)
}

// abortProcedure handles a failed procedure: aborts are left to the
// conflicting event; otherwise the connection is released.
func (u *UE) abortProcedure(proc string, err error) {
	if errors.Is(err, errAbort) {
		u.m.event(u.IMSI, proc, "aborted", "superseded by another event")
		return
	}
	u.m.event(u.IMSI, proc, "failure", err.Error())
	u.m.log.Warn("procedure failed", "procedure", proc, "imsi", u.IMSI, "err", err)
	if !errors.Is(err, errNoS1) {
		u.holdAndRelease(causeNASUnspec)
	}
}

// ---- attach ----

func (u *UE) attachReject(cause uint8, esm *nas.Message, detail string) {
	rej := u.withBackoff(nas.NewEMM(nas.AttachReject).SetU8(nas.FEMMCause, cause), cause)
	if esm != nil {
		rej.Set(nas.FESMContainer, esm.MustEncode(true))
	}
	u.sendNAS(rej)
	u.m.met.causes.With("attach", strconv.Itoa(int(cause))).Inc()
	u.m.event(u.IMSI, "attach", "reject", fmt.Sprintf("#%d %s", cause, detail))
	u.m.log.Info("attach rejected", "imsi", u.IMSI, "cause", cause, "detail", detail)
	u.emm = emmDeregistered
	u.holdAndRelease(causeNASUnspec)
}

func (u *UE) attach(e *evNAS) {
	m := u.m
	req := e.msg
	u.procedure = "attach"
	t0 := time.Now()
	atype, _ := req.U8(nas.FAttachType)
	atype &= 7
	emergency := atype == 6
	u.ueNetCap = req.Get(nas.FUENetCap)
	u.nrSecCap = req.Get(nas.FUEAddSecCap)
	if b := req.Get(nas.FMSNetCap); b != nil {
		u.msNetCap = b
	}
	if b := req.Get(nas.FDRX); b != nil {
		u.drx = b
	}
	esm, err := nas.Decode(req.Get(nas.FESMContainer), false)
	u.noPDN = err == nil && u.attachWithoutPDN(esm)
	if err != nil || (esm.Type != nas.PDNConnectivityReq && !u.noPDN) {
		u.attachReject(nas.EMMInvalidMandatoryInfo, nil, "missing PDN CONNECTIVITY REQUEST")
		return
	}
	u.cpCIoT = u.wantsCPCIoT(req)
	u.upCIoT = !u.cpCIoT && u.wantsUPCIoT(req)
	id, err := nas.DecodeEPSMobileID(req.Get(nas.FEPSMobileID))
	if err != nil {
		u.attachReject(nas.EMMInvalidMandatoryInfo, nil, "bad EPS mobile identity")
		return
	}
	switch id.Type {
	case nas.IDIMSI:
		u.adoptIMSI(id.Digits)
	case nas.IDGUTI:
		if u.IMSI == "" && !m.ownsGUTI(id.GUTI) {
			u.identifyFromPeer(e, id.GUTI)
		}
		if u.IMSI == "" {
			imsi, err := u.identify(nas.IDIMSI)
			if err != nil {
				u.abortProcedure("attach", err)
				return
			}
			u.adoptIMSI(imsi)
		}
	default:
		u.attachReject(nas.EMMUEIdentityNotDerived, nil, "IMEI-only attach not supported")
		return
	}
	m.event(u.IMSI, "attach", "attempt", fmt.Sprintf("type %d via %s", atype, e.enb.label()))
	if !emergency && !m.cfg.Admission.Allows(u.IMSI) {
		u.attachReject(u.admissionCause(), nil, "not on the admission allow-list")
		return
	}
	u.op = m.operatorForIMSI(u.IMSI)
	if u.op == nil {
		u.attachReject(nas.EMMPLMNNotAllowed, nil, "IMSI not served by any configured operator")
		return
	}
	if m.operatorForPLMN(u.tai.PLMN) == nil {
		u.attachReject(nas.EMMPLMNNotAllowed, nil, "serving PLMN not configured")
		return
	}
	if m.overloaded.Load() && !emergency {
		u.attachReject(nas.EMMCongestion, nil, "MME overloaded")
		return
	}
	if !emergency && !m.admitAttach() {
		u.attachReject(nas.EMMCongestion, nil, "attach rate limit")
		return
	}
	if len(u.pdns) > 0 {
		u.deleteAllSessions(true)
	}
	u.emm = emmDeregistered
	u.dropUnverifiedContext(e)
	if m.cfg.NAS.AlwaysAuthenticate || !e.integrity || u.sec == nil {
		if err := u.authenticate(); err != nil {
			u.failAttach(err)
			return
		}
		if err := u.securityMode(); err != nil {
			u.failAttach(err)
			return
		}
	} else {
		u.deriveKeNB(e.count)
	}
	if err := u.checkEquipment(); err != nil {
		u.failAttach(err)
		return
	}
	apn := nas.DecodeAPN(esm.Get(nas.FAPN))
	pco := esm.Get(nas.FPCO)
	if f, _ := esm.U8(nas.FESMInfoFlag); f == 1 {
		a, p, err := u.esmInformation(esm.PTI)
		if errors.Is(err, errAbort) || errors.Is(err, errNoS1) {
			u.abortProcedure("attach", err)
			return
		}
		if a != "" {
			apn = a
		}
		if p != nil {
			pco = p
		}
	}
	if err := u.updateLocation(true, emergency); err != nil {
		u.failAttach(err)
		return
	}
	var pdn *PDN
	esmOut := nas.NewESM(nas.ESMDummyMessage, 0, 0)
	if !u.noPDN {
		pdnType, _ := esm.U8(nas.FPDNType)
		var neg uint8
		pdn, neg, err = u.createPDN(apn, pdnType, pco, emergency)
		if err != nil {
			var pe *procErr
			cause := nas.ESMNetworkFailure
			if errors.As(err, &pe) && pe.esm != 0 {
				cause = pe.esm
			}
			rej := u.withAPNBackoff(nas.NewESM(nas.PDNConnectivityRej, 0, esm.PTI).SetU8(nas.FESMCause, cause), err)
			u.attachReject(nas.EMMESMFailure, rej, err.Error())
			return
		}
		esmOut = u.activateDefaultReq(pdn, esm.PTI, neg, pco)
	}
	u.allocGUTI()
	u.taiList = u.buildTAIList()
	acc := nas.NewEMM(nas.AttachAccept).SetU8(nas.FAttachResult, 1).SetU8(nas.FSpare, 0).
		SetU8(nas.FT3412, nas.GPRSTimer(time.Duration(m.cfg.NAS.T3412Min)*time.Minute)).
		Set(nas.FTAIList, nas.EncodeTAIList(u.taiList)).
		Set(nas.FESMContainer, esmOut.MustEncode(true)).
		Set(nas.FGUTI, nas.EncodeEPSMobileIDGUTI(u.guti))
	u.negotiatePowerSaving(req, acc)
	csCause := uint8(0)
	if atype == 2 {
		ok, cause, err := u.combinedUpdate(true)
		if err != nil {
			u.deleteAllSessions(true)
			u.abortProcedure("attach", err)
			return
		}
		if ok {
			acc.SetU8(nas.FAttachResult, 2)
			u.addCSResult(acc)
		}
		csCause = cause
	}
	u.addCommonAcceptIEs(acc, csCause)
	complete := func() error { return u.completeAttach(acc, pdn) }
	if pdn == nil || u.cpCIoT {
		complete = func() error { return u.completeAttachCP(acc) }
	}
	if err := complete(); err != nil {
		u.deleteAllSessions(true)
		u.failAttach(err)
		return
	}
	u.sgsTMSIComplete()
	u.emm = emmRegistered
	u.attachedAt = time.Now()
	what := "registered without PDN connection"
	if pdn != nil {
		what = fmt.Sprintf("%s %s %v", pdn.APN, pdnTypeName(pdn.Type), pdn.IPv4)
	}
	if u.cpCIoT {
		what += " (control plane CIoT)"
	}
	m.log.Info("attach complete", "imsi", u.IMSI, "guti", u.guti.String(), "session", what,
		"enb", u.s1.enb.label(), "ms", time.Since(t0).Milliseconds())
	m.event(u.IMSI, "attach", "success", what)
	u.sendEMMInformation()
}

// dropUnverifiedContext stops using the current NAS security context when
// the UE's initial message was not integrity protected with it: the UE has
// no matching context, so signalling before the next SECURITY MODE COMMAND
// must be sent unprotected (TS 24.301 4.4.4.2, 4.4.4.3).
func (u *UE) dropUnverifiedContext(e *evNAS) {
	if !e.integrity && u.sec != nil {
		u.sec.Active = false
	}
}

func (u *UE) failAttach(err error) {
	var pe *procErr
	if errors.As(err, &pe) && pe.emm != 0 {
		u.attachReject(pe.emm, nil, pe.msg)
		return
	}
	u.abortProcedure("attach", err)
}

// completeAttach performs INITIAL CONTEXT SETUP with the ATTACH ACCEPT and
// waits for both the eNB response and ATTACH COMPLETE (TS 23.401 5.3.2.1).
func (u *UE) completeAttach(acc *nas.Message, pdn *PDN) error {
	pdu, err := u.seal(acc)
	if err != nil {
		return err
	}
	b := pdn.Bearers[pdn.EBI]
	if err := u.sendS1(u.icsRequest([]s1ap.ERAB{u.erab(b, pdu)})); err != nil {
		return err
	}
	icsDone, complete := false, false
	retries := 0
	t3450 := sec2(u.m.cfg.NAS.T3450Sec)
	icsDeadline := time.Now().Add(10 * time.Second)
	matchComplete := u.matchNAS(nas.AttachComplete)
	for !(icsDone && complete) {
		ev, err := u.await(t3450, func(ev event) bool { return u.matchICS(ev) || matchComplete(ev) })
		if err == errTimeout {
			if !icsDone && time.Now().After(icsDeadline) {
				return errors.New("no INITIAL CONTEXT SETUP response")
			}
			if icsDone && !complete {
				if retries++; retries > 4 {
					return errors.New("T3450 expired: no ATTACH COMPLETE")
				}
				if err := u.sendNAS(acc); err != nil {
					return err
				}
			}
			continue
		}
		if err != nil {
			return err
		}
		switch x := ev.(type) {
		case *evS1:
			if x.pdu.Type == s1ap.Unsuccessful {
				c, _ := x.pdu.CauseIE()
				return fmt.Errorf("initial context setup failure: %s", c)
			}
			ok, _ := s1ap.DecERABList(x.pdu.Get(s1ap.IDERABSetupListCtxtSURes), s1ap.KindSetupRes)
			u.applySetupResults(ok)
			if b.ENBU == nil {
				return errors.New("eNB did not establish the default bearer")
			}
			icsDone = true
		case *evNAS:
			inner, err := nas.Decode(x.msg.Get(nas.FESMContainer), false)
			if err != nil || inner.Type != nas.ActDefaultBearerAcc {
				return errors.New("ATTACH COMPLETE without ACTIVATE DEFAULT EPS BEARER CONTEXT ACCEPT")
			}
			complete = true
		}
	}
	return u.modifyBearers([]*Bearer{b}, false)
}

func (u *UE) esmInformation(pti uint8) (string, []byte, error) {
	req := nas.NewESM(nas.ESMInfoRequest, 0, pti)
	e, err := u.transact(req, sec2(u.m.cfg.NAS.T3489Sec), 2, nas.ESMInfoResponse)
	if err != nil {
		return "", nil, err
	}
	return nas.DecodeAPN(e.msg.Get(nas.FAPN)), e.msg.Get(nas.FPCO), nil
}

func (u *UE) sendEMMInformation() {
	if !u.m.cfg.NAS.EMMInformation || u.op == nil {
		return
	}
	if info := u.buildEMMInformation(time.Now()); info != nil {
		if u.sendNAS(info) == nil {
			u.namedBy = u.nameOperator()
		}
	}
}

// nameOperator returns the operator whose network name the UE is given: the
// one owning the PLMN the UE is registered through, as the name belongs to
// the serving network (TS 24.301 5.4.5, TS 22.101), or the subscriber's own
// operator when that PLMN has no name configured. With several operators on
// one MME, a SIM of operator A on operator B's cells is shown B's name.
func (u *UE) nameOperator() *operator {
	if o := u.m.operatorForPLMN(u.tai.PLMN); o != nil && (o.cfg.FullName != "" || o.cfg.ShortName != "") {
		return o
	}
	return u.op
}

// nameChanged reports whether the UE moved to a PLMN whose network name
// differs from the one it was last sent.
func (u *UE) nameChanged() bool {
	o := u.nameOperator()
	if o == nil || o == u.namedBy {
		return false
	}
	return u.namedBy == nil || o.cfg.FullName != u.namedBy.cfg.FullName || o.cfg.ShortName != u.namedBy.cfg.ShortName
}

func (u *UE) buildEMMInformation(now time.Time) *nas.Message {
	info := nas.NewEMM(nas.EMMInformation)
	op := u.nameOperator()
	if op.cfg.FullName != "" {
		info.Set(nas.FFullName, nas.EncodeNetworkName(op.cfg.FullName))
	}
	if op.cfg.ShortName != "" {
		info.Set(nas.FShortName, nas.EncodeNetworkName(op.cfg.ShortName))
	}
	if !u.m.cfg.NAS.NITZEnabled {
		if op.cfg.FullName == "" && op.cfg.ShortName == "" {
			return nil
		}
		return info
	}
	_, off := now.Zone()
	info.SetU8(nas.FLocalTZ, nas.EncodeTimeZone(off))
	info.Set(nas.FUTCAndTZ, nas.EncodeUTCAndTZ(now))
	dst := uint8(0)
	if now.IsDST() {
		dst = 1
	}
	info.Set(nas.FDST, []byte{dst})
	return info
}

// ---- tracking area update ----

func (u *UE) tauReject(cause uint8, detail string, e *evNAS) {
	u.sendNAS(u.withBackoff(nas.NewEMM(nas.TAUReject).SetU8(nas.FEMMCause, cause), cause))
	u.m.met.causes.With("tau", strconv.Itoa(int(cause))).Inc()
	u.m.event(u.IMSI, "tau", "reject", fmt.Sprintf("#%d %s", cause, detail))
	if cause == nas.EMMImplicitlyDetached || cause == nas.EMMUEIdentityNotDerived {
		u.emm = emmDeregistered
	}
	if e.initial {
		u.holdAndRelease(causeNASUnspec)
	}
}

func (u *UE) tau(e *evNAS) {
	m := u.m
	req := e.msg
	u.procedure = "tau"
	ut, _ := req.U8(nas.FUpdateType)
	active := ut&0x08 != 0
	typ := ut & 7
	if u.IMSI == "" && !u.contextFromPeer(e) {
		u.tauReject(nas.EMMUEIdentityNotDerived, "unknown GUTI", e)
		return
	}
	if !m.cfg.Admission.Allows(u.IMSI) {
		u.tauReject(u.admissionCause(), "not on the admission allow-list", e)
		return
	}
	req = e.msg
	if u.emm != emmRegistered {
		u.tauReject(nas.EMMImplicitlyDetached, "UE is not registered", e)
		return
	}
	if !e.integrity {
		u.dropUnverifiedContext(e)
		if err := u.authenticate(); err != nil {
			u.tauFailed(err, e)
			return
		}
		if err := u.securityMode(); err != nil {
			u.tauFailed(err, e)
			return
		}
	} else if e.initial {
		u.deriveKeNB(e.count)
	}
	if u.needULR {
		if err := u.updateLocation(false, false); err != nil {
			u.tauFailed(err, e)
			return
		}
		u.needULR = false
	}
	if b := req.Get(nas.FUENetCap); b != nil {
		u.ueNetCap = b
	}
	if b := req.Get(nas.FUEAddSecCap); b != nil {
		u.nrSecCap = b
	}
	if b := req.Get(nas.FMSNetCap); b != nil {
		u.msNetCap = b
	}
	if b := req.Get(nas.FDRX); b != nil {
		u.drx = b
	}
	if st := req.Get(nas.FEPSBearerCtxStatus); st != nil {
		u.syncBearers(nas.DecodeBearerStatus(st))
	}
	if len(u.pdns) == 0 && !u.noPDN {
		u.tauReject(nas.EMMNoEPSBearerActivated, "no PDN connection", e)
		return
	}
	newList := !u.inTAIList(u.tai)
	if newList {
		u.taiList = u.buildTAIList()
	}
	realloc := m.cfg.NAS.GUTIReallocOnTAU || newList || !u.hasGUTI
	if !(active && u.ecm == ecmConnected && e.initial) {
		if err := u.announceMME(); err != nil {
			m.log.Warn("SGW not updated after MME change", "imsi", u.IMSI, "err", err)
		}
	}
	if realloc {
		u.allocGUTI()
	}
	acc := nas.NewEMM(nas.TAUAccept).SetU8(nas.FUpdateResult, 0).SetU8(nas.FSpare, 0).
		SetU8(nas.FT3412, nas.GPRSTimer(time.Duration(m.cfg.NAS.T3412Min)*time.Minute)).
		Set(nas.FTAIList, nas.EncodeTAIList(u.taiList))
	if realloc {
		acc.Set(nas.FGUTI, nas.EncodeEPSMobileIDGUTI(u.guti))
	}
	var ebis []uint8
	for _, b := range u.allBearers() {
		ebis = append(ebis, b.EBI)
	}
	acc.Set(nas.FEPSBearerCtxStatus, nas.EncodeBearerStatus(ebis))
	u.negotiatePowerSaving(req, acc)
	csCause, newTMSI := uint8(0), false
	if typ == 1 || typ == 2 {
		ok, cause, err := u.combinedUpdate(typ == 2)
		if err != nil {
			u.abortProcedure("tau", err)
			return
		}
		if ok {
			acc.SetU8(nas.FUpdateResult, 1)
			u.addCSResult(acc)
			newTMSI = u.sgs != nil && u.sgs.newTMSI
		}
		csCause = cause
	}
	u.addCommonAcceptIEs(acc, csCause)
	if err := u.sendNAS(acc); err != nil {
		return
	}
	if active && u.ecm == ecmConnected && e.initial && !u.cpCIoT && len(u.pdns) > 0 {
		if err := u.setupUserPlane(); err != nil {
			u.abortProcedure("tau", err)
			return
		}
		u.onConnected()
	}
	if realloc || newTMSI {
		for i := 0; i < 4; i++ {
			_, err := u.awaitNAS(sec2(m.cfg.NAS.T3450Sec), nas.TAUComplete)
			if err == nil {
				u.sgsTMSIComplete()
			}
			if err == nil || !errors.Is(err, errTimeout) {
				break
			}
			u.sendNAS(acc)
		}
	}
	m.event(u.IMSI, "tau", "success", fmt.Sprintf("%s type %d", u.tai, typ))
	if m.cfg.NAS.EMMInformationAfterTAU || u.nameChanged() {
		u.sendEMMInformation()
	}
	if e.initial && !active && u.paging == nil && len(u.waitingConn) == 0 {
		u.holdAndRelease(causeNASNormal)
	}
}

func (u *UE) tauFailed(err error, e *evNAS) {
	var pe *procErr
	if errors.As(err, &pe) && pe.emm != 0 {
		u.tauReject(pe.emm, pe.msg, e)
		return
	}
	u.abortProcedure("tau", err)
}

// syncBearers releases bearers the UE no longer has (TS 24.301 5.5.3.2.4).
func (u *UE) syncBearers(status map[uint8]bool) {
	for _, p := range append([]*PDN(nil), u.pdns...) {
		if !status[p.EBI] {
			u.m.log.Info("UE reports default bearer inactive; deleting PDN", "imsi", u.IMSI, "ebi", p.EBI)
			u.deleteSession(p, true)
			continue
		}
		for ebi := range p.Bearers {
			if ebi != p.EBI && !status[ebi] {
				delete(p.Bearers, ebi)
			}
		}
	}
}

// ---- service request ----

func (u *UE) serviceReject(cause uint8, detail string) {
	u.sendNAS(u.withBackoff(nas.NewEMM(nas.ServiceReject).SetU8(nas.FEMMCause, cause), cause))
	u.m.met.causes.With("service-request", strconv.Itoa(int(cause))).Inc()
	u.m.event(u.IMSI, "service-request", "reject", fmt.Sprintf("#%d %s", cause, detail))
	if cause == nas.EMMImplicitlyDetached || cause == nas.EMMUEIdentityNotDerived {
		u.emm = emmDeregistered
	}
	u.holdAndRelease(causeNASUnspec)
}

func (u *UE) serviceRequest(e *evNAS) {
	u.procedure = "service-request"
	if u.IMSI == "" || u.sec == nil {
		u.serviceReject(nas.EMMUEIdentityNotDerived, "unknown S-TMSI")
		return
	}
	if u.emm != emmRegistered {
		u.serviceReject(nas.EMMImplicitlyDetached, "UE is not registered")
		return
	}
	if cnt, err := u.sec.VerifyServiceRequest(e.pdu); err == nil {
		u.deriveKeNB(cnt)
	} else {
		u.m.log.Info("service request integrity check failed; re-authenticating", "imsi", u.IMSI, "err", err)
		u.sec.Active = false
		if err := u.authenticate(); err != nil {
			u.serviceFailed(err)
			return
		}
		if err := u.securityMode(); err != nil {
			u.serviceFailed(err)
			return
		}
	}
	if len(u.pdns) == 0 {
		u.serviceReject(nas.EMMNoEPSBearerActivated, "no PDN connection")
		return
	}
	if err := u.setupUserPlane(); err != nil {
		u.abortProcedure("service-request", err)
		return
	}
	u.onConnected()
	u.m.event(u.IMSI, "service-request", "success", u.s1.enb.label())
}

func (u *UE) serviceFailed(err error) {
	var pe *procErr
	if errors.As(err, &pe) && pe.emm != 0 {
		u.serviceReject(pe.emm, pe.msg)
		return
	}
	u.abortProcedure("service-request", err)
}

func (u *UE) extendedServiceRequest(e *evNAS) {
	u.procedure = "extended-service-request"
	st, _ := e.msg.U8(nas.FServiceType)
	if u.IMSI == "" || u.sec == nil || !e.integrity {
		u.serviceReject(nas.EMMUEIdentityNotDerived, "unknown or unprotected")
		return
	}
	if st < 3 {
		if !u.sgsAssociated() || u.m.cfg.SGs.SMSOnly {
			u.serviceReject(nas.EMMCSDomainNotAvailable, "CS fallback not available")
			return
		}
		u.csFallback(e, st)
		return
	}
	if e.initial {
		u.deriveKeNB(e.count)
		if err := u.setupUserPlane(); err != nil {
			u.abortProcedure("extended-service-request", err)
			return
		}
		u.onConnected()
	}
}

func (u *UE) onConnected() {
	if u.paging != nil {
		u.stopTimer(tPaging)
		u.m.event(u.IMSI, "paging", "success", fmt.Sprintf("attempt %d", u.paging.attempt))
		u.paging = nil
	}
	u.sgsConnected()
	u.lcsConnected()
	u.resumeBearers()
	if u.procedure != "cp-service-request" {
		// A control plane service request delivers these after its
		// SERVICE ACCEPT.
		u.smsConnected()
		u.niddConnected()
	}
	if len(u.waitingConn) > 0 {
		evs := make([]event, len(u.waitingConn))
		for i, e := range u.waitingConn {
			evs[i] = e
		}
		u.waitingConn = nil
		u.pushFront(evs...)
	}
}

// ---- detach ----

func (u *UE) ueDetach(e *evNAS) {
	u.procedure = "detach"
	dt, _ := e.msg.U8(nas.FDetachType)
	switchOff := dt&0x08 != 0
	typ := dt & 7
	if typ == 2 {
		// IMSI detach only: nothing on the EPS side.
		u.sgsDetach(false, sgsap.DetachNonEPSExplicit)
		if !switchOff {
			u.sendNAS(nas.NewEMM(nas.DetachAccept))
		}
		if e.initial {
			u.holdAndRelease(causeNASNormal)
		}
		return
	}
	if typ == 3 {
		u.sgsDetach(false, sgsap.DetachNonEPSCombined)
	} else {
		u.sgsDetach(true, sgsap.DetachEPSUE)
	}
	u.deleteAllSessions(true)
	if u.m.cfg.NAS.PurgeOnDetach && u.IMSI != "" && u.m.s6a != nil {
		imsi, dest := u.IMSI, u.hssDestination()
		go func() {
			ctx, cancel := context.WithTimeout(u.m.ctx, 5*time.Second)
			defer cancel()
			_ = u.m.s6a.Purge(ctx, imsi, dest)
		}()
	}
	if !switchOff {
		u.sendNAS(nas.NewEMM(nas.DetachAccept))
	}
	u.emm = emmDeregistered
	u.m.event(u.IMSI, "detach", "success", map[bool]string{true: "switch-off", false: "normal"}[switchOff])
	u.holdAndRelease(causeNASDetach)
	u.startTimer(tPurge, time.Duration(u.m.cfg.NAS.DeregisteredRetentionMin)*time.Minute)
}

// networkDetach detaches the UE from the network side (TS 24.301 5.5.2.3).
func (u *UE) networkDetach(reattach bool, cause uint8, reason string) {
	if u.emm != emmRegistered {
		return
	}
	u.procedure = "network-detach"
	if u.s1 != nil {
		dt := uint8(2)
		if reattach {
			dt = 1
		}
		req := nas.NewEMM(nas.DetachRequest).SetU8(nas.FDetachType, dt).SetU8(nas.FSpare, 0)
		if cause != 0 {
			req.SetU8(nas.FEMMCause, cause)
		}
		_, _ = u.transact(req, sec2(u.m.cfg.NAS.T3422Sec), 3, nas.DetachAccept)
	}
	u.finishNetworkDetach(reason)
}

// finishNetworkDetach completes local teardown after the NAS transaction.
func (u *UE) finishNetworkDetach(reason string) {
	u.sgsDetach(true, sgsap.DetachEPSNetwork)
	u.deleteAllSessions(true)
	u.emm = emmDeregistered
	if u.s1 != nil {
		u.holdAndRelease(causeNASDetach)
	}
	u.m.event(u.IMSI, "network-detach", "success", reason)
	u.startTimer(tPurge, time.Duration(u.m.cfg.NAS.DeregisteredRetentionMin)*time.Minute)
}

func (u *UE) implicitDetach(reason string) {
	if u.emm != emmRegistered {
		return
	}
	u.sgsDetach(true, sgsap.DetachEPSNetwork)
	u.deleteAllSessions(true)
	u.emm = emmDeregistered
	u.m.event(u.IMSI, "implicit-detach", "success", reason)
	u.startTimer(tPurge, time.Duration(u.m.cfg.NAS.DeregisteredRetentionMin)*time.Minute)
}

// ---- other events ----

func (u *UE) onTimer(e *evTimer) {
	if e.gen != u.timerGen[e.kind] {
		return
	}
	switch e.kind {
	case tMobileReachable:
		if u.ecm == ecmIdle {
			u.startTimer(tImplicitDetach, time.Duration(max(u.m.cfg.NAS.ImplicitDetachMin, 1))*time.Minute)
		}
	case tImplicitDetach:
		if u.ecm == ecmIdle {
			u.implicitDetach("mobile reachable and implicit detach timers expired")
		}
	case tPaging:
		u.pagingTimeout()
	case tPurge:
		if u.emm == emmDeregistered && u.s1 == nil {
			u.cancelTimers()
			u.m.ues.remove(u)
		}
	case tTransfer:
		u.finishTransfer("guard timer")
	case tIndirectFwd:
		u.deleteIndirectTunnels()
	case tSMSCP, tSMSMT:
		u.onSMSTimer(e.kind)
	case tLCS:
		u.lcsTimeout()
	}
}

func (u *UE) onAdmin(e *evAdmin) {
	var err error
	switch e.action {
	case "detach":
		if u.emm != emmRegistered {
			err = errors.New("UE is not registered")
		} else {
			u.networkDetach(false, 0, "operator request")
		}
	case "detach-reattach":
		if u.emm != emmRegistered {
			err = errors.New("UE is not registered")
		} else {
			u.networkDetach(true, 0, "operator request (re-attach)")
		}
	case "release":
		if u.s1 == nil {
			err = errors.New("UE is idle")
		} else {
			u.releaseAccessBearers()
			u.releaseS1(s1ap.Cause{Group: s1ap.CauseMisc, Value: s1ap.MiscOMIntervention})
		}
	case "page":
		if u.s1 != nil || u.emm != emmRegistered {
			err = errors.New("UE must be registered and idle to page")
		} else {
			u.startPaging("operator request", nil)
		}
	case "purge":
		u.deleteAllSessions(true)
		u.releaseS1(s1ap.Cause{Group: s1ap.CauseMisc, Value: s1ap.MiscOMIntervention})
		u.emm = emmDeregistered
		u.cancelTimers()
		u.m.ues.remove(u)
		u.m.event(u.IMSI, "purge", "success", "operator request")
	default:
		err = fmt.Errorf("unknown action %q", e.action)
	}
	if e.done != nil {
		e.done <- err
	}
}

func (u *UE) onCancelLocation(e *evCancelLocation) {
	switch e.typ {
	case diameter.CancelSubscriptionWithdrawal:
		u.networkDetach(false, 0, "HSS cancel location: subscription withdrawn")
	case diameter.CancelMMEUpdate, diameter.CancelSGSNUpdate, diameter.CancelUpdateIWF:
		// The registration moved to another node with the context (TAU or
		// handover): the sessions are in use there, so only local state is
		// removed (TS 23.401 5.3.3.1 step 14).
		if u.transferred() {
			u.finishTransfer("cancel location")
			return
		}
		u.releaseS1(causeNASNormal)
		u.pdns = nil
		u.dropTunnel()
		u.emm = emmDeregistered
		u.cancelTimers()
		u.m.ues.remove(u)
		u.m.event(u.IMSI, "cancel-location", "success", fmt.Sprintf("type %d (registered elsewhere)", e.typ))
	default:
		// The UE registered elsewhere: release locally without NAS signalling.
		u.deleteAllSessions(true)
		u.releaseS1(causeNASNormal)
		u.emm = emmDeregistered
		u.m.event(u.IMSI, "cancel-location", "success", fmt.Sprintf("type %d", e.typ))
	}
}

func (u *UE) onReplaced(e *evReplaced) {
	if e.keepSessions || u.transferred() {
		u.pdns = nil
		u.dropTunnel()
		u.s10Unbind()
	}
	u.deleteAllSessions(true)
	if u.s1 != nil {
		u.releaseS1(causeNASNormal)
	}
	u.emm = emmDeregistered
	u.cancelTimers()
	u.m.ues.remove(u)
}

func (u *UE) onS1(e *evS1) {
	p := e.pdu
	switch {
	case p.Type == s1ap.Initiating && p.Code == s1ap.ProcUEContextReleaseRequest:
		if u.s1 == nil || e.enb != u.s1.enb {
			return
		}
		if id, _ := p.MMEUEID(); id != u.s1.mmeID {
			return
		}
		c, _ := p.CauseIE()
		u.releaseAccessBearers()
		u.releaseS1(c)
		u.m.event(u.IMSI, "s1-release", "success", c.String())
	case p.Type == s1ap.Initiating && p.Code == s1ap.ProcUEContextSuspend:
		u.onSuspend(e)
	case p.Type == s1ap.Initiating && p.Code == s1ap.ProcUplinkUEAssociatedLPPa:
		u.onUplinkLPPa(e)
	case p.Type == s1ap.Initiating && p.Code == s1ap.ProcUEContextResume:
		u.onResume(e)
	case p.Type == s1ap.Initiating && p.Code == s1ap.ProcPathSwitchRequest:
		u.onPathSwitch(e)
	case p.Type == s1ap.Initiating && p.Code == s1ap.ProcHandoverPreparation:
		u.onHandoverRequired(e)
	case p.Type == s1ap.Initiating && p.Code == s1ap.ProcERABModificationIndication:
		u.onERABModificationIndication(e)
	case p.Type == s1ap.Initiating && p.Code == s1ap.ProcSecondaryRATDataUsageReport:
		u.onSecondaryRATReport(e)
	case p.Type == s1ap.Initiating && p.Code == s1ap.ProcHandoverCancel:
		mme, _ := p.MMEUEID()
		enb, _ := p.ENBUEID()
		e.enb.send(s1ap.HandoverCancelAck(mme, enb), true, mme)
	case p.Type == s1ap.Initiating && p.Code == s1ap.ProcERABReleaseIndication:
		list, _ := s1ap.DecERABList(p.Get(s1ap.IDERABReleasedList), s1ap.KindWithCause)
		for _, r := range list {
			if pdn, b := u.bearer(r.ID); b != nil {
				if r.ID == pdn.EBI {
					u.deleteSession(pdn, true)
				} else {
					delete(pdn.Bearers, r.ID)
				}
			}
		}
	default:
		u.onS1Background(e)
	}
}

func (u *UE) onS1Background(e *evS1) {
	p := e.pdu
	switch p.Code {
	case s1ap.ProcUECapabilityInfoIndication:
		if b := p.Get(s1ap.IDUERadioCapability); b != nil {
			if rc, err := s1ap.DecOctets(b); err == nil {
				u.radioCap = rc
			}
		}
	case s1ap.ProcNASNonDeliveryIndication:
		c, _ := p.CauseIE()
		u.m.log.Info("NAS non-delivery", "imsi", u.IMSI, "cause", c.String())
	case s1ap.ProcErrorIndication:
		c, _ := p.CauseIE()
		if c.Group == s1ap.CauseRadioNetwork && (c.Value == s1ap.RNUnknownENBUES1APID || c.Value == s1ap.RNUnknownPairUES1APID) {
			u.dropS1()
		}
	default:
		u.m.log.Debug("unhandled UE S1AP message", "imsi", u.IMSI, "msg", p.Name())
	}
}

func (u *UE) onS1Lost(e *evS1Lost) {
	if u.s1 == nil || u.s1.enb != e.enb || (e.mmeID != 0 && e.mmeID != u.s1.mmeID) {
		return
	}
	u.releaseAccessBearers()
	u.dropS1()
}

// ---- paging ----

func (u *UE) startPaging(reason string, ddn *evS11) {
	if u.paging != nil {
		return
	}
	u.paging = &pagingState{attempt: 1, reason: reason, since: time.Now(), ddn: ddn}
	u.sendPaging()
	u.startTimer(tPaging, sec2(u.m.cfg.NAS.T3413Sec))
}

func (u *UE) sendPaging() {
	tais := u.taiList
	if len(tais) == 0 {
		tais = []ident.TAI{u.tai}
	}
	var drx *uint8
	if v, ok := nas.PagingDRXFromDRXParam(u.drx); ok {
		drx = &v
	}
	p := s1ap.Paging(imsiIndex(u.IMSI), s1ap.STMSI{MMEC: u.guti.MMEC, MTMSI: u.guti.MTMSI}, "", u.paging.cs, tais, drx, nil)
	if ed := u.pagingEDRX(); ed != nil {
		p.Add(s1ap.IDPagingEDRXInformation, s1ap.Ignore, ed)
	}
	enbs := u.m.enbsForTAIs(tais)
	for _, enb := range enbs {
		enb.send(p, false, 0)
	}
	u.m.met.procs.With("paging", "attempt").Inc()
	u.m.log.Debug("paging", "imsi", u.IMSI, "attempt", u.paging.attempt, "enbs", len(enbs))
}

func (u *UE) pagingTimeout() {
	if u.paging == nil {
		return
	}
	if u.ecm == ecmConnected {
		u.paging = nil
		return
	}
	if u.paging.attempt <= u.m.cfg.NAS.PagingRetries {
		u.paging.attempt++
		u.sendPaging()
		u.startTimer(tPaging, sec2(u.m.cfg.NAS.T3413Sec))
		return
	}
	u.m.event(u.IMSI, "paging", "failure", u.paging.reason)
	u.sgsPagingFailed()
	u.smsPagingFailed()
	u.niddPagingFailed()
	u.lcsPagingFailed()
	if u.paging.ddn != nil && u.s11 != nil {
		ind := gtpv2.New(gtpv2.DDNFailureIndication, u.s11.remote, true, gtpv2.Cause(gtpv2.CauseUENotResponding),
			gtpv2.U8IE(gtpv2.IENodeType, 0, 0), gtpv2.IMSI(u.IMSI))
		u.m.met.s11.With("tx", gtpv2.MsgName(ind.Type)).Inc()
		u.m.s11.Send(u.s11.sgw, ind)
	}
	for _, w := range u.waitingConn {
		u.m.replyS11(w.peer, w.msg, gtpv2.New(responseType(w.msg.Type), u.remoteTEID(), true, gtpv2.Cause(gtpv2.CauseUENotResponding)))
	}
	u.waitingConn = nil
	u.paging = nil
}
