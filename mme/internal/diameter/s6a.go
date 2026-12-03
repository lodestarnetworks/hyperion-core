package diameter

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/mme/internal/ident"
)

// ULR-Flags bits (TS 29.272 7.3.7).
const (
	ULRSingleRegistration uint32 = 1 << 0
	ULRS6aIndicator       uint32 = 1 << 1
	ULRSkipSubscriberData uint32 = 1 << 2
	ULRNodeTypeIndicator  uint32 = 1 << 4
	ULRInitialAttach      uint32 = 1 << 5
)

// Cancellation types (TS 29.272 7.3.24).
const (
	CancelMMEUpdate              uint32 = 0
	CancelSGSNUpdate             uint32 = 1
	CancelSubscriptionWithdrawal uint32 = 2
	CancelUpdateIWF              uint32 = 3
	CancelInitialAttach          uint32 = 4
)

// RATTypeEUTRAN is the RAT-Type value for E-UTRAN.
const RATTypeEUTRAN uint32 = 1004

// Diameter PDN-Type values.
const (
	PDNTypeIPv4       uint32 = 0
	PDNTypeIPv6       uint32 = 1
	PDNTypeIPv4v6     uint32 = 2
	PDNTypeIPv4OrIPv6 uint32 = 3
)

// EUTRANVector is an EPS authentication vector from the HSS.
type EUTRANVector struct {
	RAND  []byte `json:"-"`
	XRES  []byte `json:"-"`
	AUTN  []byte `json:"-"`
	KASME []byte `json:"-"`
}

// APNConfig is one APN-Configuration of the subscription.
type APNConfig struct {
	ContextID     uint32   `json:"context_id"`
	Name          string   `json:"apn"`
	PDNType       uint32   `json:"pdn_type"`
	QCI           uint32   `json:"qci"`
	PriorityLevel uint32   `json:"arp_priority"`
	PreemptCap    uint32   `json:"arp_pci"` // 0 = enabled, 1 = disabled
	PreemptVuln   uint32   `json:"arp_pvi"` // 0 = enabled, 1 = disabled
	AMBRUL        uint64   `json:"ambr_ul"`
	AMBRDL        uint64   `json:"ambr_dl"`
	PGW           net.IP   `json:"pgw,omitempty"`
	PGWHost       string   `json:"pgw_host,omitempty"`
	StaticIPs     []net.IP `json:"static_ips,omitempty"`
	ChargingChars string   `json:"charging_characteristics,omitempty"`
	VPLMNAllowed  bool     `json:"vplmn_dynamic_address_allowed"`
	// Non-IP APNs: delivery over SGi (0) or through an SCEF on T6a (1).
	NonIPDelivery uint32 `json:"non_ip_delivery,omitempty"`
	SCEFID        string `json:"scef_id,omitempty"`
	SCEFRealm     string `json:"scef_realm,omitempty"`
}

// SCEFBased reports whether the APN delivers non-IP data through an SCEF.
func (c *APNConfig) SCEFBased() bool {
	return c.PDNType == PDNTypeNonIP && c.NonIPDelivery == NonIPDeliverySCEF
}

// Subscription is the EPS part of Subscription-Data.
type Subscription struct {
	MSISDN            string      `json:"msisdn"`
	Status            uint32      `json:"subscriber_status"`
	NetworkAccessMode uint32      `json:"network_access_mode"`
	AccessRestriction uint32      `json:"access_restriction"`
	ODB               uint32      `json:"odb"`
	AMBRUL            uint64      `json:"ambr_ul"`
	AMBRDL            uint64      `json:"ambr_dl"`
	DefaultContext    uint32      `json:"default_context"`
	AllAPNsIncluded   bool        `json:"all_apns_included"`
	APNs              []APNConfig `json:"apns"`
	TAUTimer          uint32      `json:"tau_timer,omitempty"`
	ChargingChars     string      `json:"charging_characteristics,omitempty"`
	UEUsageType       uint32      `json:"ue_usage_type,omitempty"`
	SMSRegistered     bool        `json:"sms_registered,omitempty"` // ULA: MME registered for SMS
}

// DefaultAPN returns the default APN configuration.
func (s *Subscription) DefaultAPN() *APNConfig {
	for i := range s.APNs {
		if s.APNs[i].ContextID == s.DefaultContext {
			return &s.APNs[i]
		}
	}
	if len(s.APNs) > 0 {
		return &s.APNs[0]
	}
	return nil
}

// FindAPN returns the configuration for apn (case-insensitive); a wildcard
// "*" configuration matches any name.
func (s *Subscription) FindAPN(apn string) *APNConfig {
	var wild *APNConfig
	for i := range s.APNs {
		switch {
		case equalFold(s.APNs[i].Name, apn):
			return &s.APNs[i]
		case s.APNs[i].Name == "*":
			wild = &s.APNs[i]
		}
	}
	return wild
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 32
		}
		if 'A' <= y && y <= 'Z' {
			y += 32
		}
		if x != y {
			return false
		}
	}
	return true
}

// ParseSubscriptionData decodes a Subscription-Data AVP.
func ParseSubscriptionData(a *AVP) *Subscription {
	s := &Subscription{}
	if a == nil {
		return s
	}
	ch := a.Children()
	if v := Find(ch, AVPMSISDN, Vendor3GPP); v != nil {
		s.MSISDN = ident.DecodeTBCD(v.Data)
	}
	s.Status = Find(ch, AVPSubscriberStatus, Vendor3GPP).Uint32()
	s.NetworkAccessMode = Find(ch, AVPNetworkAccessMode, Vendor3GPP).Uint32()
	s.AccessRestriction = Find(ch, AVPAccessRestrictionData, Vendor3GPP).Uint32()
	s.ODB = Find(ch, AVPOperatorDeterminedBarring, Vendor3GPP).Uint32()
	s.TAUTimer = Find(ch, AVPSubscribedPeriodicTAUTimer, Vendor3GPP).Uint32()
	s.UEUsageType = Find(ch, AVPUEUsageType, Vendor3GPP).Uint32()
	s.ChargingChars = Find(ch, AVPChargingCharacteristics, Vendor3GPP).String()
	if ambr := Find(ch, AVPAMBR, Vendor3GPP); ambr != nil {
		s.AMBRUL, s.AMBRDL = parseAMBR(ambr)
	}
	if prof := Find(ch, AVPAPNConfigurationProfile, Vendor3GPP); prof != nil {
		pc := prof.Children()
		s.DefaultContext = Find(pc, AVPContextIdentifier, Vendor3GPP).Uint32()
		s.AllAPNsIncluded = Find(pc, AVPAllAPNConfigsIncluded, Vendor3GPP).Uint32() == 0
		for _, apn := range FindAll(pc, AVPAPNConfiguration, Vendor3GPP) {
			s.APNs = append(s.APNs, parseAPNConfig(apn))
		}
	}
	return s
}

func parseAMBR(a *AVP) (ul, dl uint64) {
	ch := a.Children()
	ul = Find(ch, AVPMaxRequestedBandwidthUL, Vendor3GPP).Uint64()
	dl = Find(ch, AVPMaxRequestedBandwidthDL, Vendor3GPP).Uint64()
	if x := Find(ch, AVPExtMaxRequestedBWUL, Vendor3GPP); x != nil {
		ul = x.Uint64() * 1000
	}
	if x := Find(ch, AVPExtMaxRequestedBWDL, Vendor3GPP); x != nil {
		dl = x.Uint64() * 1000
	}
	return
}

func parseAPNConfig(a *AVP) APNConfig {
	ch := a.Children()
	c := APNConfig{
		ContextID:     Find(ch, AVPContextIdentifier, Vendor3GPP).Uint32(),
		Name:          Find(ch, AVPServiceSelection, 0).String(),
		PDNType:       Find(ch, AVPPDNType, Vendor3GPP).Uint32(),
		ChargingChars: Find(ch, AVPChargingCharacteristics, Vendor3GPP).String(),
		VPLMNAllowed:  Find(ch, AVPVPLMNDynamicAddressAllowed, Vendor3GPP).Uint32() == 1,
		NonIPDelivery: Find(ch, AVPNonIPDataDeliveryMech, Vendor3GPP).Uint32(),
		SCEFID:        Find(ch, AVPSCEFID, Vendor3GPP).String(),
		SCEFRealm:     Find(ch, AVPSCEFRealm, Vendor3GPP).String(),
		QCI:           9,
		PriorityLevel: 15,
		PreemptCap:    1,
		PreemptVuln:   1,
	}
	if q := Find(ch, AVPEPSSubscribedQoSProfile, Vendor3GPP); q != nil {
		qc := q.Children()
		if v := Find(qc, AVPQoSClassIdentifier, Vendor3GPP); v != nil {
			c.QCI = v.Uint32()
		}
		if arp := Find(qc, AVPAllocationRetentionPriority, Vendor3GPP); arp != nil {
			ac := arp.Children()
			if v := Find(ac, AVPPriorityLevel, Vendor3GPP); v != nil {
				c.PriorityLevel = v.Uint32()
			}
			if v := Find(ac, AVPPreemptionCapability, Vendor3GPP); v != nil {
				c.PreemptCap = v.Uint32()
			}
			if v := Find(ac, AVPPreemptionVulnerability, Vendor3GPP); v != nil {
				c.PreemptVuln = v.Uint32()
			}
		}
	}
	if ambr := Find(ch, AVPAMBR, Vendor3GPP); ambr != nil {
		c.AMBRUL, c.AMBRDL = parseAMBR(ambr)
	}
	if mip := Find(ch, AVPMIP6AgentInfo, 0); mip != nil {
		mc := mip.Children()
		if v := Find(mc, AVPMIPHomeAgentAddress, 0); v != nil {
			c.PGW = v.IP()
		}
		if h := Find(mc, AVPMIPHomeAgentHost, 0); h != nil {
			c.PGWHost = Find(h.Children(), AVPDestinationHost, 0).String()
		}
	}
	for _, ip := range FindAll(ch, AVPServedPartyIPAddress, Vendor3GPP) {
		if v := ip.IP(); v != nil {
			c.StaticIPs = append(c.StaticIPs, v)
		}
	}
	return c
}

func ambrAVP(ul, dl uint64) *AVP {
	clamp := func(v uint64) uint32 {
		if v > 0xffffffff {
			return 0xffffffff
		}
		return uint32(v)
	}
	return Group(AVPAMBR, Vendor3GPP, U32(AVPMaxRequestedBandwidthUL, Vendor3GPP, clamp(ul)),
		U32(AVPMaxRequestedBandwidthDL, Vendor3GPP, clamp(dl)))
}

// AVP encodes the subscription as Subscription-Data (used by the lab HSS).
func (s *Subscription) AVP() *AVP {
	children := []*AVP{}
	if s.MSISDN != "" {
		children = append(children, Octets(AVPMSISDN, Vendor3GPP, ident.EncodeTBCD(s.MSISDN)))
	}
	children = append(children,
		U32(AVPSubscriberStatus, Vendor3GPP, s.Status),
		U32(AVPNetworkAccessMode, Vendor3GPP, s.NetworkAccessMode),
		U32(AVPAccessRestrictionData, Vendor3GPP, s.AccessRestriction),
		ambrAVP(s.AMBRUL, s.AMBRDL))
	prof := []*AVP{U32(AVPContextIdentifier, Vendor3GPP, s.DefaultContext), U32(AVPAllAPNConfigsIncluded, Vendor3GPP, 0)}
	for _, a := range s.APNs {
		apn := []*AVP{
			U32(AVPContextIdentifier, Vendor3GPP, a.ContextID),
			U32(AVPPDNType, Vendor3GPP, a.PDNType),
			Str(AVPServiceSelection, 0, a.Name),
			Group(AVPEPSSubscribedQoSProfile, Vendor3GPP,
				U32(AVPQoSClassIdentifier, Vendor3GPP, a.QCI),
				Group(AVPAllocationRetentionPriority, Vendor3GPP,
					U32(AVPPriorityLevel, Vendor3GPP, a.PriorityLevel),
					U32(AVPPreemptionCapability, Vendor3GPP, a.PreemptCap),
					U32(AVPPreemptionVulnerability, Vendor3GPP, a.PreemptVuln))),
			ambrAVP(a.AMBRUL, a.AMBRDL),
		}
		for _, ip := range a.StaticIPs {
			apn = append(apn, Address(AVPServedPartyIPAddress, Vendor3GPP, ip))
		}
		if a.PGW != nil {
			apn = append(apn, Group(AVPMIP6AgentInfo, 0, Address(AVPMIPHomeAgentAddress, 0, a.PGW)))
		}
		if a.PDNType == PDNTypeNonIP {
			apn = append(apn, U32(AVPNonIPDataDeliveryMech, Vendor3GPP, a.NonIPDelivery).NotMandatory())
			if a.SCEFID != "" {
				apn = append(apn, Str(AVPSCEFID, Vendor3GPP, a.SCEFID).NotMandatory())
			}
			if a.SCEFRealm != "" {
				apn = append(apn, Str(AVPSCEFRealm, Vendor3GPP, a.SCEFRealm).NotMandatory())
			}
		}
		prof = append(prof, Group(AVPAPNConfiguration, Vendor3GPP, apn...))
	}
	children = append(children, Group(AVPAPNConfigurationProfile, Vendor3GPP, prof...))
	if s.TAUTimer != 0 {
		children = append(children, U32(AVPSubscribedPeriodicTAUTimer, Vendor3GPP, s.TAUTimer))
	}
	return Group(AVPSubscriptionData, Vendor3GPP, children...)
}

// S6a is the MME side of the S6a interface.
type S6a struct {
	Router *Router
	ID     *Identity
	sess   atomic.Uint64
	boot   uint32

	// SMSInMME asks the HSS to register this MME for SMS (TS 29.272
	// 5.2.1.1.1); MMENumber is the MME-Number-for-MT-SMS (E.164 digits).
	SMSInMME  bool
	MMENumber string
	// NonIP advertises support for non-IP PDN type APNs (needed for SCEF
	// based data delivery over T6a).
	NonIP bool
}

// NewS6a creates an S6a client.
func NewS6a(r *Router, id *Identity) *S6a {
	return &S6a{Router: r, ID: id, boot: uint32(time.Now().Unix())}
}

// Destination selects the HSS for a subscriber.
type Destination struct {
	Realm string
	Host  string
}

func (s *S6a) base(cmd uint32, imsi string, d Destination) *Message {
	m := NewRequest(cmd, AppS6a, true)
	m.Add(Str(AVPSessionID, 0, fmt.Sprintf("%s;%d;%d;s6a", s.ID.OriginHost, s.boot, s.sess.Add(1))),
		Group(AVPVendorSpecificAppID, 0, U32(AVPVendorID, 0, Vendor3GPP), U32(AVPAuthApplicationID, 0, AppS6a)),
		U32(AVPAuthSessionState, 0, 1))
	m.Add(s.ID.Origin()...)
	if d.Host != "" {
		m.Add(Str(AVPDestinationHost, 0, d.Host))
	}
	return m.Add(Str(AVPDestinationRealm, 0, d.Realm), Str(AVPUserName, 0, imsi))
}

// ErrNoVectors is returned when the HSS supplied no E-UTRAN vectors.
var ErrNoVectors = errors.New("s6a: no authentication vectors returned")

// AuthenticationInformation performs AIR/AIA. resync is RAND||AUTS or nil.
func (s *S6a) AuthenticationInformation(ctx context.Context, imsi string, visited ident.PLMN, n int, resync []byte, d Destination) ([]EUTRANVector, error) {
	m := s.base(CmdAIR, imsi, d)
	req := []*AVP{U32(AVPNumberOfRequestedVectors, Vendor3GPP, uint32(n)), U32(AVPImmediateResponsePreferred, Vendor3GPP, 1)}
	if resync != nil {
		req = append(req, Octets(AVPReSynchronizationInfo, Vendor3GPP, resync))
	}
	m.Add(Group(AVPRequestedEUTRANAuthInfo, Vendor3GPP, req...), Octets(AVPVisitedPLMNID, Vendor3GPP, visited[:]))
	a, err := s.Router.Send(ctx, m)
	if err != nil {
		return nil, err
	}
	if err := a.Result(); err != nil {
		return nil, err
	}
	var out []EUTRANVector
	for _, v := range FindAll(a.Find(AVPAuthenticationInfo, Vendor3GPP).Children(), AVPEUTRANVector, Vendor3GPP) {
		ch := v.Children()
		vec := EUTRANVector{
			RAND:  Find(ch, AVPRAND, Vendor3GPP).Data,
			XRES:  Find(ch, AVPXRES, Vendor3GPP).Data,
			AUTN:  Find(ch, AVPAUTN, Vendor3GPP).Data,
			KASME: Find(ch, AVPKASME, Vendor3GPP).Data,
		}
		if len(vec.RAND) == 16 && len(vec.AUTN) == 16 && len(vec.KASME) == 32 && len(vec.XRES) >= 4 {
			out = append(out, vec)
		}
	}
	if len(out) == 0 {
		return nil, ErrNoVectors
	}
	return out, nil
}

// UpdateLocation performs ULR/ULA and returns the subscription.
func (s *S6a) UpdateLocation(ctx context.Context, imsi string, visited ident.PLMN, flags uint32, imeisv string, d Destination) (*Subscription, error) {
	m := s.base(CmdULR, imsi, d)
	if len(imeisv) >= 14 {
		ti := []*AVP{Str(AVPIMEI, Vendor3GPP, imeisv[:14])}
		if len(imeisv) >= 16 {
			ti = append(ti, Str(AVPSoftwareVersion, Vendor3GPP, imeisv[14:16]))
		}
		m.Add(Group(AVPTerminalInformation, Vendor3GPP, ti...))
	}
	m.Add(U32(AVPRATType, Vendor3GPP, RATTypeEUTRAN), U32(AVPULRFlags, Vendor3GPP, flags),
		Octets(AVPVisitedPLMNID, Vendor3GPP, visited[:]))
	var features uint32
	if s.SMSInMME {
		features |= FeatureSMSInMME
	}
	if s.NonIP {
		features |= FeatureNonIPPDN
	}
	if features != 0 {
		m.Add(Group(AVPSupportedFeatures, Vendor3GPP, U32(AVPVendorID, 0, Vendor3GPP),
			U32(AVPFeatureListID, Vendor3GPP, 2), U32(AVPFeatureList, Vendor3GPP, features)).NotMandatory())
	}
	if s.SMSInMME {
		m.Add(U32(AVPSMSRegisterRequest, Vendor3GPP, SMSRegistrationRequired).NotMandatory())
		if s.MMENumber != "" {
			m.Add(Octets(AVPMMENumberForMTSMS, Vendor3GPP, ident.EncodeTBCD(s.MMENumber)).NotMandatory())
		}
	}
	a, err := s.Router.Send(ctx, m)
	if err != nil {
		return nil, err
	}
	if err := a.Result(); err != nil {
		return nil, err
	}
	sub := ParseSubscriptionData(a.Find(AVPSubscriptionData, Vendor3GPP))
	if f := a.Find(AVPULAFlags, Vendor3GPP); f != nil {
		sub.SMSRegistered = f.Uint32()&ULAMMERegisteredForSMS != 0
	}
	if len(sub.APNs) == 0 {
		return sub, &ResultError{Code: ErrorUnknownEPSSubscription, Experimental: true}
	}
	return sub, nil
}

// Purge performs PUR/PUA.
func (s *S6a) Purge(ctx context.Context, imsi string, d Destination) error {
	a, err := s.Router.Send(ctx, s.base(CmdPUR, imsi, d))
	if err != nil {
		return err
	}
	return a.Result()
}

// CancelLocationRequest builds an HSS-initiated CANCEL LOCATION REQUEST
// (TS 29.272 5.2.1.2) telling the MME at destHost to drop the subscriber.
func CancelLocationRequest(id *Identity, session, imsi, destHost, destRealm string, typ uint32) *Message {
	m := NewRequest(CmdCLR, AppS6a, true)
	m.Add(Str(AVPSessionID, 0, session),
		Group(AVPVendorSpecificAppID, 0, U32(AVPVendorID, 0, Vendor3GPP), U32(AVPAuthApplicationID, 0, AppS6a)),
		U32(AVPAuthSessionState, 0, 1))
	m.Add(id.Origin()...)
	return m.Add(Str(AVPDestinationHost, 0, destHost), Str(AVPDestinationRealm, 0, destRealm),
		Str(AVPUserName, 0, imsi), U32(AVPCancellationType, Vendor3GPP, typ))
}

// AnswerApp builds an S6a answer with the standard AVPs.
func AnswerApp(id *Identity, req *Message, result uint32, experimental bool) *Message {
	var a *Message
	if experimental {
		a = req.Answer(0)
		a.Add(ExperimentalResult(result))
	} else {
		a = req.Answer(result)
	}
	a.Add(Group(AVPVendorSpecificAppID, 0, U32(AVPVendorID, 0, Vendor3GPP), U32(AVPAuthApplicationID, 0, AppS6a)),
		U32(AVPAuthSessionState, 0, 1))
	a.Add(id.Origin()...)
	return a
}
