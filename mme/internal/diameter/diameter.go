// Package diameter implements the Diameter base protocol (RFC 6733) and the
// S6a/S6d application (3GPP TS 29.272) used between the MME and the HSS.
package diameter

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

// Header flags.
const (
	FlagRequest    uint8 = 0x80
	FlagProxiable  uint8 = 0x40
	FlagError      uint8 = 0x20
	FlagRetransmit uint8 = 0x10
)

// AVP flags.
const (
	AVPVendor    uint8 = 0x80
	AVPMandatory uint8 = 0x40
)

// Vendor and application identifiers.
const (
	Vendor3GPP uint32 = 10415
	AppCommon  uint32 = 0
	AppS6a     uint32 = 16777251
	AppS13     uint32 = 16777252
	AppRelay   uint32 = 0xffffffff
)

// Command codes.
const (
	CmdCER uint32 = 257
	CmdDWR uint32 = 280
	CmdDPR uint32 = 282
	CmdULR uint32 = 316
	CmdCLR uint32 = 317
	CmdAIR uint32 = 318
	CmdIDR uint32 = 319
	CmdDSR uint32 = 320
	CmdPUR uint32 = 321
	CmdRSR uint32 = 322
	CmdNOR uint32 = 323
)

// Base and IETF AVP codes.
const (
	AVPUserName               uint32 = 1
	AVPHostIPAddress          uint32 = 257
	AVPAuthApplicationID      uint32 = 258
	AVPAcctApplicationID      uint32 = 259
	AVPVendorSpecificAppID    uint32 = 260
	AVPSessionID              uint32 = 263
	AVPOriginHost             uint32 = 264
	AVPSupportedVendorID      uint32 = 265
	AVPVendorID               uint32 = 266
	AVPFirmwareRevision       uint32 = 267
	AVPResultCode             uint32 = 268
	AVPProductName            uint32 = 269
	AVPDisconnectCause        uint32 = 273
	AVPAuthSessionState       uint32 = 277
	AVPOriginStateID          uint32 = 278
	AVPFailedAVP              uint32 = 279
	AVPErrorMessage           uint32 = 281
	AVPRouteRecord            uint32 = 282
	AVPDestinationRealm       uint32 = 283
	AVPDestinationHost        uint32 = 293
	AVPOriginRealm            uint32 = 296
	AVPExperimentalResult     uint32 = 297
	AVPExperimentalResultCode uint32 = 298
	AVPInbandSecurityID       uint32 = 299
	AVPMIPHomeAgentAddress    uint32 = 334
	AVPMIPHomeAgentHost       uint32 = 348
	AVPMIP6AgentInfo          uint32 = 486
	AVPServiceSelection       uint32 = 493
)

// 3GPP AVP codes (vendor 10415).
const (
	AVPChargingCharacteristics     uint32 = 13
	AVPMaxRequestedBandwidthDL     uint32 = 515
	AVPMaxRequestedBandwidthUL     uint32 = 516
	AVPExtMaxRequestedBWDL         uint32 = 554
	AVPExtMaxRequestedBWUL         uint32 = 555
	AVPSupportedFeatures           uint32 = 628
	AVPFeatureListID               uint32 = 629
	AVPFeatureList                 uint32 = 630
	AVPMSISDN                      uint32 = 701
	AVPServedPartyIPAddress        uint32 = 848
	AVPQoSClassIdentifier          uint32 = 1028
	AVPRATType                     uint32 = 1032
	AVPAllocationRetentionPriority uint32 = 1034
	AVPPriorityLevel               uint32 = 1046
	AVPPreemptionCapability        uint32 = 1047
	AVPPreemptionVulnerability     uint32 = 1048
	AVPSubscriptionData            uint32 = 1400
	AVPTerminalInformation         uint32 = 1401
	AVPIMEI                        uint32 = 1402
	AVPSoftwareVersion             uint32 = 1403
	AVPULRFlags                    uint32 = 1405
	AVPULAFlags                    uint32 = 1406
	AVPVisitedPLMNID               uint32 = 1407
	AVPRequestedEUTRANAuthInfo     uint32 = 1408
	AVPNumberOfRequestedVectors    uint32 = 1410
	AVPReSynchronizationInfo       uint32 = 1411
	AVPImmediateResponsePreferred  uint32 = 1412
	AVPAuthenticationInfo          uint32 = 1413
	AVPEUTRANVector                uint32 = 1414
	AVPNetworkAccessMode           uint32 = 1417
	AVPItemNumber                  uint32 = 1419
	AVPCancellationType            uint32 = 1420
	AVPContextIdentifier           uint32 = 1423
	AVPSubscriberStatus            uint32 = 1424
	AVPOperatorDeterminedBarring   uint32 = 1425
	AVPAccessRestrictionData       uint32 = 1426
	AVPAllAPNConfigsIncluded       uint32 = 1428
	AVPAPNConfigurationProfile     uint32 = 1429
	AVPAPNConfiguration            uint32 = 1430
	AVPEPSSubscribedQoSProfile     uint32 = 1431
	AVPVPLMNDynamicAddressAllowed  uint32 = 1432
	AVPAMBR                        uint32 = 1435
	AVPPDNGWAllocationType         uint32 = 1438
	AVPIDAFlags                    uint32 = 1441
	AVPPUAFlags                    uint32 = 1442
	AVPRAND                        uint32 = 1447
	AVPXRES                        uint32 = 1448
	AVPAUTN                        uint32 = 1449
	AVPKASME                       uint32 = 1450
	AVPPDNType                     uint32 = 1456
	AVPIDRFlags                    uint32 = 1490
	AVPUESRVCCCapability           uint32 = 1615
	AVPSubscribedPeriodicTAUTimer  uint32 = 1619
	AVPPURFlags                    uint32 = 1635
	AVPCLRFlags                    uint32 = 1638
	AVPUEUsageType                 uint32 = 1680
)

// Result codes.
const (
	Success                     uint32 = 2001
	UnableToDeliver             uint32 = 3002
	TooBusy                     uint32 = 3004
	AuthenticationRejected      uint32 = 4001
	AuthDataUnavailable         uint32 = 4181
	ErrorUserUnknown            uint32 = 5001
	AuthorizationRejected       uint32 = 5003
	ErrorRoamingNotAllowed      uint32 = 5004
	MissingAVP                  uint32 = 5005
	NoCommonApplication         uint32 = 5010
	UnableToComply              uint32 = 5012
	ErrorUnknownEPSSubscription uint32 = 5420
	ErrorRATNotAllowed          uint32 = 5421
	ErrorEquipmentUnknown       uint32 = 5422
)

// AVP is a Diameter attribute-value pair. Grouped AVPs keep their encoded
// children in Data; use Children to decode them.
type AVP struct {
	Code   uint32
	Flags  uint8
	Vendor uint32
	Data   []byte
}

func avp(code, vendor uint32, data []byte) *AVP {
	f := AVPMandatory
	if vendor != 0 {
		f |= AVPVendor
	}
	return &AVP{Code: code, Flags: f, Vendor: vendor, Data: data}
}

// Octets builds an OctetString/UTF8String AVP.
func Octets(code, vendor uint32, b []byte) *AVP { return avp(code, vendor, b) }

// Str builds a UTF8String / DiameterIdentity AVP.
func Str(code, vendor uint32, s string) *AVP { return avp(code, vendor, []byte(s)) }

// U32 builds an Unsigned32 / Enumerated AVP.
func U32(code, vendor uint32, v uint32) *AVP {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return avp(code, vendor, b)
}

// U64 builds an Unsigned64 AVP.
func U64(code, vendor uint32, v uint64) *AVP {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return avp(code, vendor, b)
}

// Address builds an Address AVP.
func Address(code, vendor uint32, ip net.IP) *AVP {
	if v4 := ip.To4(); v4 != nil {
		return avp(code, vendor, append([]byte{0, 1}, v4...))
	}
	return avp(code, vendor, append([]byte{0, 2}, ip.To16()...))
}

// Group builds a Grouped AVP from children (nil children are skipped).
func Group(code, vendor uint32, children ...*AVP) *AVP {
	var b []byte
	for _, c := range children {
		if c != nil {
			b = c.marshal(b)
		}
	}
	return avp(code, vendor, b)
}

// NotMandatory clears the M flag (e.g. Supported-Features).
func (a *AVP) NotMandatory() *AVP { a.Flags &^= AVPMandatory; return a }

func (a *AVP) headerLen() int {
	if a.Flags&AVPVendor != 0 {
		return 12
	}
	return 8
}

func (a *AVP) marshal(b []byte) []byte {
	l := a.headerLen() + len(a.Data)
	var h [12]byte
	binary.BigEndian.PutUint32(h[0:4], a.Code)
	binary.BigEndian.PutUint32(h[4:8], uint32(l))
	h[4] = a.Flags
	b = append(b, h[:8]...)
	if a.Flags&AVPVendor != 0 {
		binary.BigEndian.PutUint32(h[8:12], a.Vendor)
		b = append(b, h[8:12]...)
	}
	b = append(b, a.Data...)
	for pad := (4 - l%4) % 4; pad > 0; pad-- {
		b = append(b, 0)
	}
	return b
}

// ParseAVPs decodes a sequence of AVPs.
func ParseAVPs(b []byte) ([]*AVP, error) {
	var out []*AVP
	for len(b) > 0 {
		if len(b) < 8 {
			return out, errors.New("diameter: truncated AVP header")
		}
		code := binary.BigEndian.Uint32(b[0:4])
		flags := b[4]
		l := int(binary.BigEndian.Uint32(b[4:8]) & 0xffffff)
		hl := 8
		var vendor uint32
		if flags&AVPVendor != 0 {
			if len(b) < 12 {
				return out, errors.New("diameter: truncated vendor AVP")
			}
			vendor = binary.BigEndian.Uint32(b[8:12])
			hl = 12
		}
		if l < hl || l > len(b) {
			return out, fmt.Errorf("diameter: bad AVP %d length %d", code, l)
		}
		out = append(out, &AVP{Code: code, Flags: flags, Vendor: vendor, Data: append([]byte(nil), b[hl:l]...)})
		padded := l + (4-l%4)%4
		if padded > len(b) {
			padded = len(b)
		}
		b = b[padded:]
	}
	return out, nil
}

// Children decodes a grouped AVP.
func (a *AVP) Children() []*AVP {
	if a == nil {
		return nil
	}
	c, _ := ParseAVPs(a.Data)
	return c
}

// Uint32 decodes an Unsigned32 value (0 if malformed).
func (a *AVP) Uint32() uint32 {
	if a == nil || len(a.Data) < 4 {
		return 0
	}
	return binary.BigEndian.Uint32(a.Data)
}

// Uint64 decodes an Unsigned64 value (also accepts Unsigned32).
func (a *AVP) Uint64() uint64 {
	if a == nil {
		return 0
	}
	switch len(a.Data) {
	case 8:
		return binary.BigEndian.Uint64(a.Data)
	case 4:
		return uint64(binary.BigEndian.Uint32(a.Data))
	}
	return 0
}

// String returns the value as text.
func (a *AVP) String() string {
	if a == nil {
		return ""
	}
	return string(a.Data)
}

// IP decodes an Address AVP.
func (a *AVP) IP() net.IP {
	if a == nil || len(a.Data) < 6 {
		return nil
	}
	switch binary.BigEndian.Uint16(a.Data) {
	case 1:
		return net.IP(a.Data[2:6])
	case 2:
		if len(a.Data) >= 18 {
			return net.IP(a.Data[2:18])
		}
	}
	return nil
}

// Find returns the first AVP with the code and vendor in list.
func Find(list []*AVP, code, vendor uint32) *AVP {
	for _, a := range list {
		if a.Code == code && a.Vendor == vendor {
			return a
		}
	}
	return nil
}

// FindAll returns all AVPs with the code and vendor in list.
func FindAll(list []*AVP, code, vendor uint32) []*AVP {
	var out []*AVP
	for _, a := range list {
		if a.Code == code && a.Vendor == vendor {
			out = append(out, a)
		}
	}
	return out
}

// Message is a Diameter message.
type Message struct {
	pinnedGMLC bool // request received over a configured inbound SLg connection

	Flags uint8
	Code  uint32
	App   uint32
	HBH   uint32
	E2E   uint32
	AVPs  []*AVP
}

// NewRequest starts a request.
func NewRequest(code, app uint32, proxiable bool) *Message {
	f := FlagRequest
	if proxiable {
		f |= FlagProxiable
	}
	return &Message{Flags: f, Code: code, App: app}
}

// Add appends AVPs (nil entries are skipped).
func (m *Message) Add(avps ...*AVP) *Message {
	for _, a := range avps {
		if a != nil {
			m.AVPs = append(m.AVPs, a)
		}
	}
	return m
}

// IsRequest reports the R flag.
func (m *Message) IsRequest() bool { return m.Flags&FlagRequest != 0 }

// Find returns the first top-level AVP.
func (m *Message) Find(code, vendor uint32) *AVP { return Find(m.AVPs, code, vendor) }

// FindAll returns every top-level AVP with the code.
func (m *Message) FindAll(code, vendor uint32) []*AVP { return FindAll(m.AVPs, code, vendor) }

// Marshal encodes the message.
func (m *Message) Marshal() []byte {
	b := make([]byte, 20, 512)
	for _, a := range m.AVPs {
		b = a.marshal(b)
	}
	binary.BigEndian.PutUint32(b[0:4], uint32(len(b)))
	b[0] = 1
	binary.BigEndian.PutUint32(b[4:8], m.Code)
	b[4] = m.Flags
	binary.BigEndian.PutUint32(b[8:12], m.App)
	binary.BigEndian.PutUint32(b[12:16], m.HBH)
	binary.BigEndian.PutUint32(b[16:20], m.E2E)
	return b
}

// Parse decodes a message.
func Parse(b []byte) (*Message, error) {
	if len(b) < 20 {
		return nil, errors.New("diameter: short message")
	}
	if b[0] != 1 {
		return nil, fmt.Errorf("diameter: unsupported version %d", b[0])
	}
	l := int(binary.BigEndian.Uint32(b[0:4]) & 0xffffff)
	if l < 20 || l > len(b) {
		return nil, errors.New("diameter: bad length")
	}
	m := &Message{
		Flags: b[4],
		Code:  binary.BigEndian.Uint32(b[4:8]) & 0xffffff,
		App:   binary.BigEndian.Uint32(b[8:12]),
		HBH:   binary.BigEndian.Uint32(b[12:16]),
		E2E:   binary.BigEndian.Uint32(b[16:20]),
	}
	var err error
	m.AVPs, err = ParseAVPs(b[20:l])
	return m, err
}

// ReadMessage reads one length-delimited message from a byte stream.
func ReadMessage(r io.Reader) ([]byte, error) {
	var h [20]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	l := int(binary.BigEndian.Uint32(h[0:4]) & 0xffffff)
	if h[0] != 1 || l < 20 || l > 1<<20 {
		return nil, fmt.Errorf("diameter: bad header (version %d, length %d)", h[0], l)
	}
	b := make([]byte, l)
	copy(b, h[:])
	if _, err := io.ReadFull(r, b[20:]); err != nil {
		return nil, err
	}
	return b, nil
}

// Answer builds an answer to request m with a Result-Code.
func (m *Message) Answer(resultCode uint32) *Message {
	a := &Message{Code: m.Code, App: m.App, HBH: m.HBH, E2E: m.E2E, Flags: m.Flags & FlagProxiable}
	if sid := m.Find(AVPSessionID, 0); sid != nil {
		a.Add(Str(AVPSessionID, 0, sid.String()))
	}
	if resultCode != 0 {
		a.Add(U32(AVPResultCode, 0, resultCode))
	}
	if resultCode >= 3000 && resultCode < 4000 {
		a.Flags |= FlagError
	}
	return a
}

// ResultError is a non-success Diameter result.
type ResultError struct {
	Code         uint32
	Experimental bool
}

func (e *ResultError) Error() string {
	kind := "Result-Code"
	if e.Experimental {
		kind = "Experimental-Result-Code"
	}
	return fmt.Sprintf("diameter %s %d", kind, e.Code)
}

// Result returns nil for DIAMETER_SUCCESS or a *ResultError.
func (m *Message) Result() error {
	if rc := m.Find(AVPResultCode, 0); rc != nil {
		if c := rc.Uint32(); c != Success {
			return &ResultError{Code: c}
		}
		return nil
	}
	if er := m.Find(AVPExperimentalResult, 0); er != nil {
		if c := Find(er.Children(), AVPExperimentalResultCode, 0); c != nil && c.Uint32() != Success {
			return &ResultError{Code: c.Uint32(), Experimental: true}
		}
		return nil
	}
	return &ResultError{Code: UnableToComply}
}

// ExperimentalResult builds an Experimental-Result AVP.
func ExperimentalResult(code uint32) *AVP {
	return Group(AVPExperimentalResult, 0, U32(AVPVendorID, 0, Vendor3GPP), U32(AVPExperimentalResultCode, 0, code))
}

// CommandName returns a short name for a command code.
func CommandName(code uint32, request bool) string {
	n := map[uint32]string{CmdCER: "CE", CmdDWR: "DW", CmdDPR: "DP", CmdULR: "UL", CmdCLR: "CL", CmdAIR: "AI",
		CmdIDR: "ID", CmdDSR: "DS", CmdPUR: "PU", CmdRSR: "RS", CmdNOR: "NO"}[code]
	if n == "" {
		n = fmt.Sprintf("Cmd%d", code)
	}
	if request {
		return n + "R"
	}
	return n + "A"
}
