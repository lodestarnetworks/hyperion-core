package diameter

// SLg (3GPP TS 29.172): location services between the MME and a GMLC.
// The GMLC asks for a UE's location (Provide-Location); the MME reports
// emergency call origination and release (Location-Report, EPC-LR).

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/mme/internal/ident"
)

// AppSLg is the SLg application.
const AppSLg uint32 = 16777255

// SLg command codes.
const (
	CmdPLR uint32 = 8388620 // Provide-Location
	CmdLRR uint32 = 8388621 // Location-Report
)

// SLg AVP codes (3GPP vendor).
const (
	AVPSLgLocationType          uint32 = 2500
	AVPLCSEPSClientName         uint32 = 2501
	AVPLCSRequestorName         uint32 = 2502
	AVPLCSPriority              uint32 = 2503
	AVPLCSQoS                   uint32 = 2504
	AVPHorizontalAccuracy       uint32 = 2505
	AVPVerticalAccuracy         uint32 = 2506
	AVPVelocityRequested        uint32 = 2508
	AVPResponseTime             uint32 = 2509
	AVPSupportedGADShapes       uint32 = 2510
	AVPAccuracyFulfilment       uint32 = 2513
	AVPAgeOfLocationEstimate    uint32 = 2514
	AVPEUTRANPositioningData    uint32 = 2516
	AVPECGI                     uint32 = 2517
	AVPLocationEvent            uint32 = 2518
	AVPLCSServiceTypeID         uint32 = 2520
	AVPLCSQoSClass              uint32 = 2523
	AVPLRRFlags                 uint32 = 2530
	AVPLCSReferenceNumber       uint32 = 2531
	AVPPLRFlags                 uint32 = 2545
	AVPServingNode              uint32 = 2401
	AVPMMEName                  uint32 = 2402
	AVPMMERealm                 uint32 = 2408
	AVPLCSFormatIndicator       uint32 = 1237
	AVPLCSNameString            uint32 = 1238
	AVPLCSClientType            uint32 = 1241
	AVPLocationEstimate         uint32 = 1242
	ErrorUnreachableUser        uint32 = 4221
	ErrorSuspendedUser          uint32 = 4222
	ErrorDetachedUser           uint32 = 4223
	ErrorPositioningDenied      uint32 = 4224
	ErrorPositioningFailed      uint32 = 4225
	ErrorUnknownUnreachableLCSC uint32 = 4226
)

// SLg-Location-Type values.
const (
	LocationCurrent            uint32 = 0
	LocationCurrentOrLastKnown uint32 = 1
	LocationInitial            uint32 = 2
)

// Location-Event values.
const (
	EventEmergencyOrigination uint32 = 0
	EventEmergencyRelease     uint32 = 1
)

// LocationRequest is a parsed Provide-Location-Request.
var ErrLocationDenied = errors.New("location privacy or procedure cannot be satisfied")

type LocationRequest struct {
	RequireESMLC bool // pinned production GMLC requires an observed E-SMLC fix

	IMSI       string
	MSISDN     string
	IMEI       string
	Type       uint32 // SLg-Location-Type
	ClientType uint32 // LCS-Client-Type (0 emergency services)
	ClientName string
	Horizontal int // requested horizontal accuracy code (-1 none)
}

// ParsePLR decodes a Provide-Location-Request.
func ParsePLR(m *Message) (*LocationRequest, error) {
	r := &LocationRequest{IMSI: m.Find(AVPUserName, 0).String(), Horizontal: -1}
	if v := m.Find(AVPMSISDN, Vendor3GPP); v != nil {
		r.MSISDN = ident.DecodeTBCD(v.Data)
	}
	r.IMEI = m.Find(AVPIMEI, Vendor3GPP).String()
	lt := m.Find(AVPSLgLocationType, Vendor3GPP)
	if lt == nil || (r.IMSI == "" && r.MSISDN == "") {
		return nil, ErrMissingAVP
	}
	r.Type = lt.Uint32()
	r.ClientType = m.Find(AVPLCSClientType, Vendor3GPP).Uint32()
	if m.pinnedGMLC {
		client := m.FindAll(AVPLCSClientType, 0)
		if len(client) != 1 || len(client[0].Data) != 4 || client[0].Uint32() > 3 || m.Find(AVPLCSClientType, Vendor3GPP) != nil ||
			len(m.FindAll(AVPSLgLocationType, Vendor3GPP)) != 1 || len(lt.Data) != 4 || r.Type > LocationCurrentOrLastKnown ||
			m.Find(AVPLCSEPSClientName, Vendor3GPP) == nil || len(m.FindAll(AVPSessionID, 0)) != 1 || m.Find(AVPAuthSessionState, 0).Uint32() != 1 {
			return nil, ErrLocationDenied
		}
		r.ClientType = client[0].Uint32()
		r.RequireESMLC = true
		// Handset notification and consent are not implemented. Never start
		// positioning when a supplied privacy condition cannot be met.
		if !gmlcPrivacyAllowed(m, r.ClientType) {
			return nil, ErrLocationDenied
		}
	}
	if cn := m.Find(AVPLCSEPSClientName, Vendor3GPP); cn != nil {
		r.ClientName = Find(cn.Children(), AVPLCSNameString, Vendor3GPP).String()
	}
	if q := m.Find(AVPLCSQoS, Vendor3GPP); q != nil {
		if h := Find(q.Children(), AVPHorizontalAccuracy, Vendor3GPP); h != nil {
			r.Horizontal = int(h.Uint32() & 0x7f)
		}
	}
	return r, nil
}

// An explicit permission without a notification requirement is supported.
func gmlcPrivacyAllowed(m *Message, clientType uint32) bool {
	seen := false
	for _, a := range m.AVPs {
		switch a.Code {
		case 2512: // a bare LCS-Privacy-Check is not an applicable policy
			return false
		case 2521, 2522: // LCS-Privacy-Check-Non-Session or -Session
			if seen || a.Vendor != Vendor3GPP {
				return false
			}
			seen = true
			children, err := ParseAVPs(a.Data)
			v := FindAll(children, 2512, Vendor3GPP)
			if err != nil || len(children) != 1 || len(v) != 1 || len(v[0].Data) != 4 || v[0].Uint32() > 4 {
				return false
			}
			// The production GMLC's UE notification policy applies to
			// value-added clients. Emergency and operator requests retain
			// their existing client-class handling.
			if clientType == 1 && v[0].Uint32() != 0 {
				return false
			}
		}
	}
	return true
}

// LocationResult is the answer to a location request.
type LocationResult struct {
	Code         uint32 // Success or an experimental SLg code
	Experimental bool
	Estimate     []byte // GAD shape (Location-Estimate)
	Fulfilled    bool
	AgeMinutes   int // -1: current
	ECGI         *ident.ECGI
	Positioning  []byte // EUTRAN-Positioning-Data
}

// EncodeECGI encodes the ECGI AVP value (PLMN then the 28-bit cell identity).
func EncodeECGI(c ident.ECGI) []byte {
	return []byte{c.PLMN[0], c.PLMN[1], c.PLMN[2], byte(c.ECI>>24) & 0x0f, byte(c.ECI >> 16), byte(c.ECI >> 8), byte(c.ECI)}
}

// AnswerPLR builds the Provide-Location-Answer.
func AnswerPLR(id *Identity, req *Message, r LocationResult) *Message {
	a := AnswerFor(id, req, AppSLg, r.Code, r.Experimental)
	if r.Code != Success || r.Experimental {
		return a
	}
	if len(r.Estimate) > 0 {
		if req.pinnedGMLC {
			a.Add(gmlcEstimate(r.Estimate))
		} else {
			a.Add(Octets(AVPLocationEstimate, Vendor3GPP, r.Estimate))
		}
		f := uint32(1)
		if r.Fulfilled {
			f = 0
		}
		a.Add(U32(AVPAccuracyFulfilment, Vendor3GPP, f))
	}
	if r.AgeMinutes >= 0 {
		a.Add(U32(AVPAgeOfLocationEstimate, Vendor3GPP, uint32(r.AgeMinutes)))
	}
	if len(r.Positioning) > 0 {
		a.Add(Octets(AVPEUTRANPositioningData, Vendor3GPP, r.Positioning))
	}
	if r.ECGI != nil {
		a.Add(Octets(AVPECGI, Vendor3GPP, EncodeECGI(*r.ECGI)))
	}
	return a
}

// The deployed GMLC's base Diameter Location-Estimate AVP represents an
// uncertainty-circle shape in the low nibble, as emitted by its serving MME.
func gmlcEstimate(estimate []byte) *AVP {
	data := append([]byte(nil), estimate...)
	if len(data) == 8 && data[0] == 0x10 {
		data[0] = 0x01
	}
	return Octets(AVPLocationEstimate, 0, data)
}

// ProvideLocationRequest builds a Provide-Location-Request (GMLC
// simulators and tests).
func ProvideLocationRequest(id *Identity, session, destHost, destRealm, imsi string, clientType uint32, horizontal int) *Message {
	m := NewRequest(CmdPLR, AppSLg, true)
	m.Add(Str(AVPSessionID, 0, session),
		Group(AVPVendorSpecificAppID, 0, U32(AVPVendorID, 0, Vendor3GPP), U32(AVPAuthApplicationID, 0, AppSLg)),
		U32(AVPAuthSessionState, 0, 1))
	m.Add(id.Origin()...)
	m.Add(Str(AVPDestinationHost, 0, destHost), Str(AVPDestinationRealm, 0, destRealm),
		U32(AVPSLgLocationType, Vendor3GPP, LocationCurrent), Str(AVPUserName, 0, imsi),
		Group(AVPLCSEPSClientName, Vendor3GPP, Str(AVPLCSNameString, Vendor3GPP, "lab-gmlc"),
			U32(AVPLCSFormatIndicator, Vendor3GPP, 0)),
		U32(AVPLCSClientType, Vendor3GPP, clientType))
	if horizontal >= 0 {
		m.Add(Group(AVPLCSQoS, Vendor3GPP, U32(AVPHorizontalAccuracy, Vendor3GPP, uint32(horizontal))))
	}
	return m
}

// SLg is the MME side of SLg towards a GMLC (Location-Report).
type SLg struct {
	Router *Router
	ID     *Identity
	Realm  string
	Host   string
	sess   atomic.Uint64
	boot   uint32
}

// NewSLg creates an SLg client.
func NewSLg(r *Router, id *Identity, realm, host string) *SLg {
	return &SLg{Router: r, ID: id, Realm: realm, Host: host, boot: uint32(time.Now().Unix())}
}

// Report is the content of a Location-Report-Request.
type Report struct {
	Event    uint32
	IMSI     string
	MSISDN   string
	IMEI     string
	Estimate []byte
	ECGI     *ident.ECGI
	MMEName  string
	MMERealm string
}

// LocationReport sends a Location-Report-Request.
func (s *SLg) LocationReport(ctx context.Context, r Report) error {
	m := NewRequest(CmdLRR, AppSLg, true)
	m.Add(Str(AVPSessionID, 0, fmt.Sprintf("%s;%d;%d;slg", s.ID.OriginHost, s.boot, s.sess.Add(1))),
		Group(AVPVendorSpecificAppID, 0, U32(AVPVendorID, 0, Vendor3GPP), U32(AVPAuthApplicationID, 0, AppSLg)),
		U32(AVPAuthSessionState, 0, 1))
	m.Add(s.ID.Origin()...)
	if s.Host != "" {
		m.Add(Str(AVPDestinationHost, 0, s.Host))
	}
	m.Add(Str(AVPDestinationRealm, 0, s.Realm), U32(AVPLocationEvent, Vendor3GPP, r.Event))
	if r.IMSI != "" {
		m.Add(Str(AVPUserName, 0, r.IMSI))
	}
	if r.MSISDN != "" {
		m.Add(Octets(AVPMSISDN, Vendor3GPP, ident.EncodeTBCD(r.MSISDN)))
	}
	if len(r.IMEI) >= 14 {
		m.Add(Str(AVPIMEI, Vendor3GPP, r.IMEI[:14]))
	}
	if len(r.Estimate) > 0 {
		m.Add(Octets(AVPLocationEstimate, Vendor3GPP, r.Estimate))
	}
	if r.ECGI != nil {
		m.Add(Octets(AVPECGI, Vendor3GPP, EncodeECGI(*r.ECGI)))
	}
	if r.MMEName != "" {
		m.Add(Group(AVPServingNode, Vendor3GPP, Str(AVPMMEName, Vendor3GPP, r.MMEName), Str(AVPMMERealm, Vendor3GPP, r.MMERealm)))
	}
	a, err := s.Router.Send(ctx, m)
	if err != nil {
		return err
	}
	return a.Result()
}
