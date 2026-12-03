package diameter

// SGd (3GPP TS 29.338): short messages between the MME and an SMS centre
// (SMS-IWMSC, SMS-GMSC or SMS router) for SMS in MME. The MME sends
// MO-Forward-Short-Message (OFR) and answers MT-Forward-Short-Message
// (TFR); reachability alerts go to the HSS in an S6a NOTIFY (Alert-Reason).

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/mme/internal/ident"
)

// AppSGd is the SGd/Gdd application.
const AppSGd uint32 = 16777313

// SGd command codes.
const (
	CmdOFR uint32 = 8388645 // MO-Forward-Short-Message
	CmdTFR uint32 = 8388646 // MT-Forward-Short-Message
)

// SGd and SMS-related AVP codes (3GPP vendor).
const (
	AVPSCAddress                        uint32 = 3300
	AVPSMRPUI                           uint32 = 3301
	AVPTFRFlags                         uint32 = 3302
	AVPSMDeliveryFailureCause           uint32 = 3303
	AVPSMEnumeratedDeliveryFailureCause uint32 = 3304
	AVPSMDiagnosticInfo                 uint32 = 3305
	AVPSMDeliveryTimer                  uint32 = 3306
	AVPSMDeliveryStartTime              uint32 = 3307
	AVPSMRPMTI                          uint32 = 3308
	AVPAbsentUserDiagnosticSM           uint32 = 3322
	AVPOFRFlags                         uint32 = 3328
	AVPMaximumRetransmissionTime        uint32 = 3330
	AVPRequestedRetransmissionTime      uint32 = 3331
	AVPUserIdentifier                   uint32 = 3102
	AVPMMENumberForMTSMS                uint32 = 1645
	AVPSMSRegisterRequest               uint32 = 1648
	AVPAlertReason                      uint32 = 1434
	AVPNORFlags                         uint32 = 1443
)

// Experimental result codes (TS 29.338 7.2.3).
const (
	ErrorAbsentUser           uint32 = 5550
	ErrorUserBusyForMTSMS     uint32 = 5551
	ErrorFacilityNotSupported uint32 = 5552
	ErrorIllegalUser          uint32 = 5553
	ErrorIllegalEquipment     uint32 = 5554
	ErrorSMDeliveryFailure    uint32 = 5555
	ErrorServiceNotSubscribed uint32 = 5556
	ErrorServiceBarred        uint32 = 5557
	ErrorMWDListFull          uint32 = 5558
)

// SM-Enumerated-Delivery-Failure-Cause values (TS 29.338 5.3.3.5).
const (
	SMFailMemoryCapacityExceeded uint32 = 0
	SMFailEquipmentProtocolError uint32 = 1
	SMFailEquipmentNotSMEquipped uint32 = 2
	SMFailUnknownServiceCentre   uint32 = 3
	SMFailSCCongestion           uint32 = 4
	SMFailInvalidSMEAddress      uint32 = 5
	SMFailUserNotSCUser          uint32 = 6
)

// Absent-User-Diagnostic-SM values (TS 23.040 3.3.2).
const (
	AbsentNoPagingResponse       uint32 = 0
	AbsentIMSIDetached           uint32 = 1
	AbsentRoamingRestriction     uint32 = 2
	AbsentTemporarilyUnavailable uint32 = 13
)

// Alert-Reason values (TS 29.272 7.3.83).
const (
	AlertUEPresent         uint32 = 0
	AlertUEMemoryAvailable uint32 = 1
)

// SMS-Register-Request values (TS 29.272 7.3.162).
const (
	SMSRegistrationRequired     uint32 = 0
	SMSRegistrationNotPreferred uint32 = 1
	SMSNoPreference             uint32 = 2
)

// S6a features of Feature-List-ID 2 (TS 29.272 table 7.3.10/2).
const (
	FeatureSMSInMME   uint32 = 1 << 0
	FeatureNonIPPDN   uint32 = 1 << 21
	FeatureNRSecondry uint32 = 1 << 27
)

// ULA-Flags (TS 29.272 7.3.8).
const ULAMMERegisteredForSMS uint32 = 1 << 1

const ntpEpochOffset = 2208988800

// Time encodes a Time AVP (NTP seconds, RFC 6733 4.3.1).
func Time(code, vendor uint32, t time.Time) *AVP {
	return U32(code, vendor, uint32(t.Unix()+ntpEpochOffset))
}

// Time decodes a Time AVP (zero when absent).
func (a *AVP) Time() time.Time {
	if a == nil || len(a.Data) < 4 {
		return time.Time{}
	}
	return time.Unix(int64(a.Uint32())-ntpEpochOffset, 0)
}

// AnswerFor builds an answer for a vendor-specific application.
func AnswerFor(id *Identity, req *Message, app, result uint32, experimental bool) *Message {
	var a *Message
	if experimental {
		a = req.Answer(0)
		a.Add(ExperimentalResult(result))
	} else {
		a = req.Answer(result)
	}
	a.Add(Group(AVPVendorSpecificAppID, 0, U32(AVPVendorID, 0, Vendor3GPP), U32(AVPAuthApplicationID, 0, app)),
		U32(AVPAuthSessionState, 0, 1))
	a.Add(id.Origin()...)
	return a
}

// SGd is the MME side of SGd towards one SMS centre.
type SGd struct {
	TopLevelMSISDN bool // peer-specific MSISDN placement and encoding in OFR
	Router         *Router
	ID             *Identity
	Realm          string // Destination-Realm of the SMS centre
	Host           string // optional Destination-Host
	sess           atomic.Uint64
	boot           uint32
}

// NewSGd creates an SGd client.
func NewSGd(r *Router, id *Identity, realm, host string) *SGd {
	return &SGd{Router: r, ID: id, Realm: realm, Host: host, boot: uint32(time.Now().Unix())}
}

// MOResult is the outcome of a mobile originated short message.
type MOResult struct {
	Report       []byte // SM-RP-UI from the SMS centre (SMS-SUBMIT-REPORT)
	Code         uint32 // Result-Code or Experimental-Result-Code
	Experimental bool
	FailureCause int // SM-Enumerated-Delivery-Failure-Cause, -1 when absent
}

// OK reports success.
func (r *MOResult) OK() bool { return r.Code == Success && !r.Experimental }

// MOForward sends MO-Forward-Short-Message for a TPDU the UE submitted to
// the service centre sc (TBCD digits as in SC-Address).
func (s *SGd) MOForward(ctx context.Context, imsi, msisdn string, sc, tpdu []byte) (*MOResult, error) {
	m := s.request(CmdOFR)
	m.Add(Octets(AVPSCAddress, Vendor3GPP, sc))
	uid := []*AVP{Str(AVPUserName, 0, imsi)}
	if msisdn != "" {
		if s.TopLevelMSISDN {
			encoded, err := smscMSISDN(msisdn)
			if err != nil {
				return nil, err
			}
			m.Add(Octets(AVPMSISDN, Vendor3GPP, encoded))
		} else {
			uid = append(uid, Octets(AVPMSISDN, Vendor3GPP, ident.EncodeTBCD(msisdn)))
		}
	}
	m.Add(Group(AVPUserIdentifier, Vendor3GPP, uid...), Octets(AVPSMRPUI, Vendor3GPP, tpdu))
	a, err := s.Router.Send(ctx, m)
	if err != nil {
		return nil, err
	}
	res := &MOResult{Code: Success, FailureCause: -1}
	if rc := a.Find(AVPResultCode, 0); rc != nil {
		res.Code = rc.Uint32()
	} else if er := a.Find(AVPExperimentalResult, 0); er != nil {
		res.Code, res.Experimental = Find(er.Children(), AVPExperimentalResultCode, 0).Uint32(), true
	}
	if f := a.Find(AVPSMDeliveryFailureCause, Vendor3GPP); f != nil {
		if c := Find(f.Children(), AVPSMEnumeratedDeliveryFailureCause, Vendor3GPP); c != nil {
			res.FailureCause = int(c.Uint32())
		}
	}
	if ui := a.Find(AVPSMRPUI, Vendor3GPP); ui != nil {
		res.Report = ui.Data
	}
	return res, nil
}

// MTRequest is a parsed MT-Forward-Short-Message request.
type MTRequest struct {
	IMSI         string
	SC           []byte // SC-Address (TBCD digits)
	TPDU         []byte // SMS-DELIVER or SMS-STATUS-REPORT
	MoreMessages bool
	MTI          uint32        // SM-RP-MTI: 0 SMS-DELIVER, 1 status report
	Timer        time.Duration // SM-Delivery-Timer: how long the SMS centre waits
}

// ErrMissingAVP reports a request without a mandatory AVP.
var ErrMissingAVP = errors.New("diameter: missing mandatory AVP")

// ParseTFR decodes an MT-Forward-Short-Message request.
func ParseTFR(m *Message) (*MTRequest, error) {
	r := &MTRequest{IMSI: m.Find(AVPUserName, 0).String()}
	sc, ui := m.Find(AVPSCAddress, Vendor3GPP), m.Find(AVPSMRPUI, Vendor3GPP)
	if r.IMSI == "" || sc == nil || ui == nil || len(ui.Data) == 0 {
		return nil, ErrMissingAVP
	}
	r.SC, r.TPDU = sc.Data, ui.Data
	if f := m.Find(AVPTFRFlags, Vendor3GPP); f != nil {
		r.MoreMessages = f.Uint32()&1 != 0
	}
	if t := m.Find(AVPSMRPMTI, Vendor3GPP); t != nil {
		r.MTI = t.Uint32()
	}
	if t := m.Find(AVPSMDeliveryTimer, Vendor3GPP); t != nil {
		r.Timer = time.Duration(t.Uint32()) * time.Second
	}
	return r, nil
}

// MTOutcome describes the MT-Forward-Short-Message answer.
type MTOutcome struct {
	Code         uint32 // Success, or an experimental code when Experimental
	Experimental bool
	FailureCause int    // SM-Enumerated-Delivery-Failure-Cause (with ErrorSMDeliveryFailure), -1 none
	Diagnostic   []byte // SM-Diagnostic-Info
	Report       []byte // SM-RP-UI: the UE's SMS-DELIVER-REPORT
	Absent       int    // Absent-User-Diagnostic-SM (with ErrorAbsentUser), -1 none
	RetryAt      time.Time
}

// AnswerTFR builds the MT-Forward-Short-Message answer.
func AnswerTFR(id *Identity, req *Message, o MTOutcome) *Message {
	a := AnswerFor(id, req, AppSGd, o.Code, o.Experimental)
	if o.Absent >= 0 && o.Experimental && o.Code == ErrorAbsentUser {
		a.Add(U32(AVPAbsentUserDiagnosticSM, Vendor3GPP, uint32(o.Absent)))
	}
	if o.FailureCause >= 0 {
		ch := []*AVP{U32(AVPSMEnumeratedDeliveryFailureCause, Vendor3GPP, uint32(o.FailureCause))}
		if len(o.Diagnostic) > 0 {
			ch = append(ch, Octets(AVPSMDiagnosticInfo, Vendor3GPP, o.Diagnostic))
		}
		a.Add(Group(AVPSMDeliveryFailureCause, Vendor3GPP, ch...))
	}
	if len(o.Report) > 0 {
		a.Add(Octets(AVPSMRPUI, Vendor3GPP, o.Report))
	}
	if !o.RetryAt.IsZero() {
		a.Add(Time(AVPRequestedRetransmissionTime, Vendor3GPP, o.RetryAt))
	}
	return a
}

// MTForwardRequest builds an MT-Forward-Short-Message request (used by
// SMS centre simulators and tests).
func MTForwardRequest(id *Identity, session, destHost, destRealm, imsi string, sc, tpdu []byte, more bool) *Message {
	m := NewRequest(CmdTFR, AppSGd, true)
	m.Add(Str(AVPSessionID, 0, session),
		Group(AVPVendorSpecificAppID, 0, U32(AVPVendorID, 0, Vendor3GPP), U32(AVPAuthApplicationID, 0, AppSGd)),
		U32(AVPAuthSessionState, 0, 1))
	m.Add(id.Origin()...)
	m.Add(Str(AVPDestinationHost, 0, destHost), Str(AVPDestinationRealm, 0, destRealm), Str(AVPUserName, 0, imsi),
		Octets(AVPSCAddress, Vendor3GPP, sc), Octets(AVPSMRPUI, Vendor3GPP, tpdu), U32(AVPSMRPMTI, Vendor3GPP, 0))
	if more {
		m.Add(U32(AVPTFRFlags, Vendor3GPP, 1))
	}
	return m
}

// NotifyAlert sends an S6a NOTIFY REQUEST with Alert-Reason (TS 29.272
// 5.2.5.1.1): a UE the SMS centre could not reach is present again, or has
// memory for messages again. The HSS then alerts the service centres.
func (s *S6a) NotifyAlert(ctx context.Context, imsi string, reason uint32, d Destination) error {
	m := s.base(CmdNOR, imsi, d)
	m.Add(U32(AVPAlertReason, Vendor3GPP, reason))
	a, err := s.Router.Send(ctx, m)
	if err != nil {
		return err
	}
	return a.Result()
}
