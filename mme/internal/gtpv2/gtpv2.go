// Package gtpv2 implements GTPv2-C (3GPP TS 29.274) for the S11 interface:
// the message and IE codec plus a UDP endpoint with T3/N3 retransmission,
// duplicate-request handling and path management (Echo, restart detection).
package gtpv2

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"

	"lodestarnetworks.co.uk/mme/internal/ident"
)

// Message types.
const (
	EchoRequest                     uint8 = 1
	EchoResponse                    uint8 = 2
	VersionNotSupported             uint8 = 3
	CreateSessionRequest            uint8 = 32
	CreateSessionResponse           uint8 = 33
	ModifyBearerRequest             uint8 = 34
	ModifyBearerResponse            uint8 = 35
	DeleteSessionRequest            uint8 = 36
	DeleteSessionResponse           uint8 = 37
	ModifyBearerCommand             uint8 = 64
	ModifyBearerFailureIndication   uint8 = 65
	DeleteBearerCommand             uint8 = 66
	DeleteBearerFailureIndication   uint8 = 67
	BearerResourceCommand           uint8 = 68
	BearerResourceFailureInd        uint8 = 69
	DDNFailureIndication            uint8 = 70
	StopPagingIndication            uint8 = 73
	CreateBearerRequest             uint8 = 95
	CreateBearerResponse            uint8 = 96
	UpdateBearerRequest             uint8 = 97
	UpdateBearerResponse            uint8 = 98
	DeleteBearerRequest             uint8 = 99
	DeleteBearerResponse            uint8 = 100
	DeletePDNConnectionSetRequest   uint8 = 101
	DeletePDNConnectionSetResponse  uint8 = 102
	CreateIndirectFwdTunnelRequest  uint8 = 166
	CreateIndirectFwdTunnelResponse uint8 = 167
	DeleteIndirectFwdTunnelRequest  uint8 = 168
	DeleteIndirectFwdTunnelResponse uint8 = 169
	ReleaseAccessBearersRequest     uint8 = 170
	ReleaseAccessBearersResponse    uint8 = 171
	DownlinkDataNotification        uint8 = 176
	DownlinkDataNotificationAck     uint8 = 177
	PGWRestartNotification          uint8 = 179
	PGWRestartNotificationAck       uint8 = 180
	ModifyAccessBearersRequest      uint8 = 211
	ModifyAccessBearersResponse     uint8 = 212
)

var responseTypes = map[uint8]bool{
	EchoResponse: true, VersionNotSupported: true, CreateSessionResponse: true, ModifyBearerResponse: true,
	DeleteSessionResponse: true, 39: true, ModifyBearerFailureIndication: true, DeleteBearerFailureIndication: true,
	BearerResourceFailureInd: true, CreateBearerResponse: true, UpdateBearerResponse: true, DeleteBearerResponse: true,
	DeletePDNConnectionSetResponse: true, CreateIndirectFwdTunnelResponse: true, DeleteIndirectFwdTunnelResponse: true,
	ReleaseAccessBearersResponse: true, DownlinkDataNotificationAck: true, PGWRestartNotificationAck: true,
	ModifyAccessBearersResponse: true,
}

// IsResponse reports whether the message type is a response/triggered reply.
func IsResponse(t uint8) bool { return responseTypes[t] }

var msgNames = map[uint8]string{
	EchoRequest: "EchoRequest", EchoResponse: "EchoResponse", CreateSessionRequest: "CreateSessionRequest",
	CreateSessionResponse: "CreateSessionResponse", ModifyBearerRequest: "ModifyBearerRequest",
	ModifyBearerResponse: "ModifyBearerResponse", DeleteSessionRequest: "DeleteSessionRequest",
	DeleteSessionResponse: "DeleteSessionResponse", CreateBearerRequest: "CreateBearerRequest",
	CreateBearerResponse: "CreateBearerResponse", UpdateBearerRequest: "UpdateBearerRequest",
	UpdateBearerResponse: "UpdateBearerResponse", DeleteBearerRequest: "DeleteBearerRequest",
	DeleteBearerResponse: "DeleteBearerResponse", ReleaseAccessBearersRequest: "ReleaseAccessBearersRequest",
	ReleaseAccessBearersResponse: "ReleaseAccessBearersResponse", DownlinkDataNotification: "DownlinkDataNotification",
	DownlinkDataNotificationAck: "DownlinkDataNotificationAck", DDNFailureIndication: "DDNFailureIndication",
	DeleteBearerCommand: "DeleteBearerCommand", DeleteBearerFailureIndication: "DeleteBearerFailureIndication",
	PGWRestartNotification: "PGWRestartNotification", PGWRestartNotificationAck: "PGWRestartNotificationAck",
	CreateIndirectFwdTunnelRequest:  "CreateIndirectDataForwardingTunnelRequest",
	CreateIndirectFwdTunnelResponse: "CreateIndirectDataForwardingTunnelResponse",
	DeleteIndirectFwdTunnelRequest:  "DeleteIndirectDataForwardingTunnelRequest",
	DeleteIndirectFwdTunnelResponse: "DeleteIndirectDataForwardingTunnelResponse",
	StopPagingIndication:            "StopPagingIndication", DeletePDNConnectionSetRequest: "DeletePDNConnectionSetRequest",
}

// MsgName returns a readable message name.
func MsgName(t uint8) string {
	if n, ok := msgNames[t]; ok {
		return n
	}
	return fmt.Sprintf("GTPv2(%d)", t)
}

// IE types.
const (
	IEIMSI                    uint8 = 1
	IECause                   uint8 = 2
	IERecovery                uint8 = 3
	IEAPN                     uint8 = 71
	IEAMBR                    uint8 = 72
	IEEBI                     uint8 = 73
	IEIPAddress               uint8 = 74
	IEMEI                     uint8 = 75
	IEMSISDN                  uint8 = 76
	IEIndication              uint8 = 77
	IEPCO                     uint8 = 78
	IEPAA                     uint8 = 79
	IEBearerQoS               uint8 = 80
	IERATType                 uint8 = 82
	IEServingNetwork          uint8 = 83
	IEBearerTFT               uint8 = 84
	IEULI                     uint8 = 86
	IEFTEID                   uint8 = 87
	IEDelayValue              uint8 = 92
	IEBearerContext           uint8 = 93
	IEChargingID              uint8 = 94
	IEChargingCharacteristics uint8 = 95
	IEBearerFlags             uint8 = 97
	IEPDNType                 uint8 = 99
	IEPTI                     uint8 = 100
	IEUETimeZone              uint8 = 114
	IEFCause                  uint8 = 119
	IEAPNRestriction          uint8 = 127
	IESelectionMode           uint8 = 128
	IENodeType                uint8 = 135
	IEFQDN                    uint8 = 136
	IEARP                     uint8 = 155
	IEPagingServiceInfo       uint8 = 186
	IEExtendedPCO             uint8 = 197
)

// F-TEID interface types.
const (
	IfS1UeNB          uint8 = 0
	IfS1USGW          uint8 = 1
	IfS5S8SGWU        uint8 = 4
	IfS5S8PGWU        uint8 = 5
	IfS5S8SGWC        uint8 = 6
	IfS5S8PGWC        uint8 = 7
	IfS11MME          uint8 = 10
	IfS11SGW          uint8 = 11
	IfS10MME          uint8 = 12
	IfS3MME           uint8 = 13
	IfENBDLForwarding uint8 = 19
	IfENBULForwarding uint8 = 20
	IfSGWDLForwarding uint8 = 23
	IfSGWULForwarding uint8 = 28
)

// Cause values.
const (
	CauseAccepted                uint8 = 16
	CauseAcceptedPartially       uint8 = 17
	CauseNewPDNTypeNetworkPref   uint8 = 18
	CauseNewPDNTypeSingleAddr    uint8 = 19
	CauseContextNotFound         uint8 = 64
	CauseInvalidMessageFormat    uint8 = 65
	CauseServiceNotSupported     uint8 = 68
	CauseMandatoryIEIncorrect    uint8 = 69
	CauseMandatoryIEMissing      uint8 = 70
	CauseSystemFailure           uint8 = 72
	CauseNoResources             uint8 = 73
	CauseMissingOrUnknownAPN     uint8 = 78
	CauseDeniedInRAT             uint8 = 82
	CausePreferredPDNTypeNotSup  uint8 = 83
	CauseAllDynamicAddrOccupied  uint8 = 84
	CauseUENotResponding         uint8 = 87
	CauseUERefuses               uint8 = 88
	CauseServiceDenied           uint8 = 89
	CauseUnableToPageUE          uint8 = 90
	CauseNoMemory                uint8 = 91
	CauseUserAuthFailed          uint8 = 92
	CauseAPNAccessDenied         uint8 = 93
	CauseRequestRejected         uint8 = 94
	CauseRemotePeerNotResponding uint8 = 100
	CauseCollision               uint8 = 101
	CauseConditionalIEMissing    uint8 = 103
	CauseTemporarilyRejectedHO   uint8 = 110
	CauseAPNCongestion           uint8 = 113
	CauseMultiplePDNNotAllowed   uint8 = 116
)

// Accepted reports whether a cause value means success.
func Accepted(c uint8) bool { return c >= 16 && c <= 63 }

// RATTypeEUTRAN is the RAT Type value for E-UTRAN.
const RATTypeEUTRAN uint8 = 6

// IE is a GTPv2 information element; grouped IEs keep their encoded children in Data.
type IE struct {
	Type     uint8
	Instance uint8
	Data     []byte
}

// Message is a GTPv2-C message.
type Message struct {
	Type    uint8
	HasTEID bool
	TEID    uint32
	Seq     uint32
	IEs     []*IE
}

// New creates a message; hasTEID selects the TEID-present header form.
func New(t uint8, teid uint32, hasTEID bool, ies ...*IE) *Message {
	m := &Message{Type: t, TEID: teid, HasTEID: hasTEID}
	return m.Add(ies...)
}

// Add appends IEs, skipping nil.
func (m *Message) Add(ies ...*IE) *Message {
	for _, ie := range ies {
		if ie != nil {
			m.IEs = append(m.IEs, ie)
		}
	}
	return m
}

func marshalIEs(b []byte, ies []*IE) []byte {
	for _, ie := range ies {
		b = append(b, ie.Type, byte(len(ie.Data)>>8), byte(len(ie.Data)), ie.Instance&0x0f)
		b = append(b, ie.Data...)
	}
	return b
}

// Marshal encodes the message.
func (m *Message) Marshal() []byte {
	b := make([]byte, 0, 256)
	flags := byte(0x40)
	if m.HasTEID {
		flags |= 0x08
	}
	b = append(b, flags, m.Type, 0, 0)
	if m.HasTEID {
		b = binary.BigEndian.AppendUint32(b, m.TEID)
	}
	b = append(b, byte(m.Seq>>16), byte(m.Seq>>8), byte(m.Seq), 0)
	b = marshalIEs(b, m.IEs)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)-4))
	return b
}

// ParseIEs decodes a sequence of IEs.
func ParseIEs(b []byte) ([]*IE, error) {
	var out []*IE
	for len(b) > 0 {
		if len(b) < 4 {
			return out, errors.New("gtpv2: truncated IE header")
		}
		l := int(binary.BigEndian.Uint16(b[1:3]))
		if 4+l > len(b) {
			return out, fmt.Errorf("gtpv2: IE %d length %d exceeds message", b[0], l)
		}
		out = append(out, &IE{Type: b[0], Instance: b[3] & 0x0f, Data: append([]byte(nil), b[4:4+l]...)})
		b = b[4+l:]
	}
	return out, nil
}

// Parse decodes a GTPv2-C message (piggybacked messages are ignored).
func Parse(b []byte) (*Message, error) {
	if len(b) < 8 {
		return nil, errors.New("gtpv2: short message")
	}
	if b[0]>>5 != 2 {
		return nil, fmt.Errorf("gtpv2: version %d", b[0]>>5)
	}
	m := &Message{Type: b[1], HasTEID: b[0]&0x08 != 0}
	l := int(binary.BigEndian.Uint16(b[2:4])) + 4
	if l > len(b) {
		return nil, errors.New("gtpv2: length exceeds datagram")
	}
	off := 4
	if m.HasTEID {
		if l < 12 {
			return nil, errors.New("gtpv2: short header")
		}
		m.TEID = binary.BigEndian.Uint32(b[4:8])
		off = 8
	}
	m.Seq = uint32(b[off])<<16 | uint32(b[off+1])<<8 | uint32(b[off+2])
	var err error
	m.IEs, err = ParseIEs(b[off+4 : l])
	return m, err
}

// Find returns the first top-level IE of type/instance.
func (m *Message) Find(t, inst uint8) *IE { return FindIE(m.IEs, t, inst) }

// FindAll returns all top-level IEs of a type and instance.
func (m *Message) FindAll(t, inst uint8) []*IE { return FindAllIE(m.IEs, t, inst) }

// FindIE searches a list.
func FindIE(list []*IE, t, inst uint8) *IE {
	for _, ie := range list {
		if ie.Type == t && ie.Instance == inst {
			return ie
		}
	}
	return nil
}

// FindAllIE returns all matching IEs.
func FindAllIE(list []*IE, t, inst uint8) []*IE {
	var out []*IE
	for _, ie := range list {
		if ie.Type == t && ie.Instance == inst {
			out = append(out, ie)
		}
	}
	return out
}

// Children decodes a grouped IE.
func (ie *IE) Children() []*IE {
	if ie == nil {
		return nil
	}
	c, _ := ParseIEs(ie.Data)
	return c
}

// U8 returns the first octet (0 if absent).
func (ie *IE) U8() uint8 {
	if ie == nil || len(ie.Data) == 0 {
		return 0
	}
	return ie.Data[0]
}

// U32 returns a 4-octet value.
func (ie *IE) U32() uint32 {
	if ie == nil || len(ie.Data) < 4 {
		return 0
	}
	return binary.BigEndian.Uint32(ie.Data)
}

// Raw builds an IE from bytes.
func Raw(t, inst uint8, data []byte) *IE { return &IE{Type: t, Instance: inst, Data: data} }

// Grouped builds a grouped IE.
func Grouped(t, inst uint8, children ...*IE) *IE {
	var nn []*IE
	for _, c := range children {
		if c != nil {
			nn = append(nn, c)
		}
	}
	return &IE{Type: t, Instance: inst, Data: marshalIEs(nil, nn)}
}

// U8IE builds a one-octet IE.
func U8IE(t, inst, v uint8) *IE { return Raw(t, inst, []byte{v}) }

// IMSI builds an IMSI IE.
func IMSI(imsi string) *IE { return Raw(IEIMSI, 0, ident.EncodeTBCD(imsi)) }

// MSISDN builds an MSISDN IE.
func MSISDN(d string) *IE {
	if d == "" {
		return nil
	}
	return Raw(IEMSISDN, 0, ident.EncodeTBCD(d))
}

// MEI builds an MEI IE from an IMEI/IMEISV.
func MEI(d string) *IE {
	if d == "" {
		return nil
	}
	return Raw(IEMEI, 0, ident.EncodeTBCD(d))
}

// Cause builds a Cause IE.
func Cause(v uint8) *IE { return Raw(IECause, 0, []byte{v, 0}) }

// Recovery builds a Recovery (restart counter) IE.
func Recovery(v uint8) *IE { return U8IE(IERecovery, 0, v) }

// EBI builds an EPS Bearer ID IE.
func EBI(inst, v uint8) *IE { return U8IE(IEEBI, inst, v&0x0f) }

// APN builds an APN IE (DNS label encoding).
func APN(apn string) *IE {
	var out []byte
	for _, l := range strings.Split(apn, ".") {
		if l != "" {
			out = append(out, byte(len(l)))
			out = append(out, l...)
		}
	}
	return Raw(IEAPN, 0, out)
}

// DecodeAPN decodes an APN IE value.
func DecodeAPN(b []byte) string {
	var parts []string
	for len(b) > 0 && int(b[0])+1 <= len(b) {
		parts = append(parts, string(b[1:1+b[0]]))
		b = b[1+b[0]:]
	}
	return strings.Join(parts, ".")
}

// AMBR builds an APN-AMBR IE (kbit/s).
func AMBR(ulKbps, dlKbps uint32) *IE {
	b := binary.BigEndian.AppendUint32(nil, ulKbps)
	return Raw(IEAMBR, 0, binary.BigEndian.AppendUint32(b, dlKbps))
}

// ParseAMBR decodes an AMBR IE (kbit/s).
func ParseAMBR(ie *IE) (ul, dl uint32) {
	if ie == nil || len(ie.Data) < 8 {
		return 0, 0
	}
	return binary.BigEndian.Uint32(ie.Data[0:4]), binary.BigEndian.Uint32(ie.Data[4:8])
}

// ServingNetwork builds a Serving Network IE.
func ServingNetwork(p ident.PLMN) *IE { return Raw(IEServingNetwork, 0, p[:]) }

// ULI builds a User Location Information IE with TAI and/or ECGI.
func ULI(tai *ident.TAI, ecgi *ident.ECGI) *IE {
	b := []byte{0}
	if tai != nil {
		b[0] |= 0x08
		b = append(b, tai.PLMN[:]...)
		b = append(b, byte(tai.TAC>>8), byte(tai.TAC))
	}
	if ecgi != nil {
		b[0] |= 0x10
		b = append(b, ecgi.PLMN[:]...)
		b = binary.BigEndian.AppendUint32(b, ecgi.ECI&0x0fffffff)
	}
	return Raw(IEULI, 0, b)
}

// FTEID is a fully qualified TEID.
type FTEID struct {
	Interface uint8  `json:"interface"`
	TEID      uint32 `json:"teid"`
	IPv4      net.IP `json:"ipv4,omitempty"`
	IPv6      net.IP `json:"ipv6,omitempty"`
}

// IP returns the preferred address.
func (f FTEID) IP() net.IP {
	if f.IPv4 != nil {
		return f.IPv4
	}
	return f.IPv6
}

// IE encodes the F-TEID with the given instance.
func (f FTEID) IE(inst uint8) *IE {
	b := []byte{f.Interface & 0x3f}
	b = binary.BigEndian.AppendUint32(b, f.TEID)
	if v4 := f.IPv4.To4(); v4 != nil {
		b[0] |= 0x80
		b = append(b, v4...)
	}
	if f.IPv6 != nil && f.IPv6.To4() == nil {
		b[0] |= 0x40
		b = append(b, f.IPv6.To16()...)
	}
	return Raw(IEFTEID, inst, b)
}

// ParseFTEID decodes an F-TEID IE.
func ParseFTEID(ie *IE) (FTEID, error) {
	if ie == nil || len(ie.Data) < 5 {
		return FTEID{}, errors.New("gtpv2: missing F-TEID")
	}
	d := ie.Data
	f := FTEID{Interface: d[0] & 0x3f, TEID: binary.BigEndian.Uint32(d[1:5])}
	off := 5
	if d[0]&0x80 != 0 {
		if len(d) < off+4 {
			return f, errors.New("gtpv2: short F-TEID")
		}
		f.IPv4 = net.IP(append([]byte(nil), d[off:off+4]...))
		off += 4
	}
	if d[0]&0x40 != 0 {
		if len(d) < off+16 {
			return f, errors.New("gtpv2: short F-TEID")
		}
		f.IPv6 = net.IP(append([]byte(nil), d[off:off+16]...))
	}
	return f, nil
}

// PDN types (PAA / PDN Type IE).
const (
	PDNIPv4   uint8 = 1
	PDNIPv6   uint8 = 2
	PDNIPv4v6 uint8 = 3
	PDNNonIP  uint8 = 4
)

// PAA is a PDN address allocation.
type PAA struct {
	Type      uint8  `json:"type"`
	IPv4      net.IP `json:"ipv4,omitempty"`
	IPv6      net.IP `json:"ipv6,omitempty"`
	PrefixLen uint8  `json:"prefix_len,omitempty"`
}

// IE encodes the PAA.
func (p PAA) IE() *IE {
	b := []byte{p.Type & 7}
	v6 := func() {
		b = append(b, p.PrefixLen)
		ip := p.IPv6
		if ip == nil {
			ip = net.IPv6zero
		}
		b = append(b, ip.To16()...)
	}
	v4 := func() {
		ip := p.IPv4.To4()
		if ip == nil {
			ip = net.IPv4zero.To4()
		}
		b = append(b, ip...)
	}
	switch p.Type {
	case PDNIPv4:
		v4()
	case PDNIPv6:
		v6()
	case PDNIPv4v6:
		v6()
		v4()
	}
	return Raw(IEPAA, 0, b)
}

// ParsePAA decodes a PAA IE.
func ParsePAA(ie *IE) (PAA, error) {
	if ie == nil || len(ie.Data) < 1 {
		return PAA{}, errors.New("gtpv2: missing PAA")
	}
	d := ie.Data
	p := PAA{Type: d[0] & 7}
	switch {
	case p.Type == PDNIPv4 && len(d) >= 5:
		p.IPv4 = net.IP(append([]byte(nil), d[1:5]...))
	case p.Type == PDNIPv6 && len(d) >= 18:
		p.PrefixLen, p.IPv6 = d[1], net.IP(append([]byte(nil), d[2:18]...))
	case p.Type == PDNIPv4v6 && len(d) >= 22:
		p.PrefixLen, p.IPv6 = d[1], net.IP(append([]byte(nil), d[2:18]...))
		p.IPv4 = net.IP(append([]byte(nil), d[18:22]...))
	default:
		return p, errors.New("gtpv2: malformed PAA")
	}
	return p, nil
}

// BearerQoS mirrors the Bearer QoS IE. PCI/PVI keep GTP semantics:
// true means pre-emption capability/vulnerability is DISABLED. Rates in kbit/s.
type BearerQoS struct {
	PCI   bool   `json:"pci_disabled"`
	PL    uint8  `json:"priority_level"`
	PVI   bool   `json:"pvi_disabled"`
	QCI   uint8  `json:"qci"`
	MBRUL uint64 `json:"mbr_ul"`
	MBRDL uint64 `json:"mbr_dl"`
	GBRUL uint64 `json:"gbr_ul"`
	GBRDL uint64 `json:"gbr_dl"`
}

func put40(b []byte, v uint64) []byte {
	return append(b, byte(v>>32), byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

func get40(b []byte) uint64 {
	return uint64(b[0])<<32 | uint64(b[1])<<24 | uint64(b[2])<<16 | uint64(b[3])<<8 | uint64(b[4])
}

// IE encodes the Bearer QoS.
func (q BearerQoS) IE() *IE {
	f := (q.PL & 0x0f) << 2
	if q.PCI {
		f |= 0x40
	}
	if q.PVI {
		f |= 0x01
	}
	b := []byte{f, q.QCI}
	for _, v := range []uint64{q.MBRUL, q.MBRDL, q.GBRUL, q.GBRDL} {
		b = put40(b, v)
	}
	return Raw(IEBearerQoS, 0, b)
}

// ParseBearerQoS decodes a Bearer QoS IE.
func ParseBearerQoS(ie *IE) (BearerQoS, error) {
	if ie == nil || len(ie.Data) < 22 {
		return BearerQoS{}, errors.New("gtpv2: missing/short Bearer QoS")
	}
	d := ie.Data
	return BearerQoS{
		PCI: d[0]&0x40 != 0, PL: d[0] >> 2 & 0x0f, PVI: d[0]&0x01 != 0, QCI: d[1],
		MBRUL: get40(d[2:7]), MBRDL: get40(d[7:12]), GBRUL: get40(d[12:17]), GBRDL: get40(d[17:22]),
	}, nil
}

// Indication builds an Indication IE from flag octets (at least two octets
// are sent, as required since Release 8).
func Indication(octets ...byte) *IE {
	for len(octets) < 2 {
		octets = append(octets, 0)
	}
	return Raw(IEIndication, 0, octets)
}

// Indication flag helpers (octet index, bit mask).
const (
	IndDAF = 0x80 // octet 1
	IndHI  = 0x20 // octet 1
	IndOI  = 0x08 // octet 1
	IndSI  = 0x02 // octet 2
	IndMSV = 0x01 // octet 2
)

// UETimeZone builds a UE Time Zone IE.
func UETimeZone(tz byte, dst uint8) *IE { return Raw(IEUETimeZone, 0, []byte{tz, dst & 3}) }

// ChargingCharacteristics builds the IE from a 4-hex-digit string or 2 octets.
func ChargingCharacteristics(b []byte) *IE {
	if len(b) != 2 {
		return nil
	}
	return Raw(IEChargingCharacteristics, 0, b)
}

// DataOrNil returns the IE value, or nil for a missing IE.
func (ie *IE) DataOrNil() []byte {
	if ie == nil {
		return nil
	}
	return ie.Data
}
