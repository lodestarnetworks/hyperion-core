// Package sgsap implements SGsAP (3GPP TS 29.118), the SGs interface between
// the MME and an MSC/VLR used for CS fallback, SMS over SGs and combined
// EPS/IMSI attach: the TLV message codec and an SCTP association with
// automatic reconnection.
package sgsap

import (
	"errors"
	"fmt"
	"strings"

	"lodestarnetworks.co.uk/mme/internal/ident"
)

// SCTP port and payload protocol identifier (TS 29.118 7.1).
const (
	Port = 29118
	PPID = 0
)

// Message types (TS 29.118 9.2).
const (
	PagingRequest         uint8 = 1
	PagingReject          uint8 = 2
	ServiceRequest        uint8 = 6
	DownlinkUnitdata      uint8 = 7
	UplinkUnitdata        uint8 = 8
	LocationUpdateRequest uint8 = 9
	LocationUpdateAccept  uint8 = 10
	LocationUpdateReject  uint8 = 11
	TMSIReallocComplete   uint8 = 12
	AlertRequest          uint8 = 13
	AlertAck              uint8 = 14
	AlertReject           uint8 = 15
	UEActivityIndication  uint8 = 16
	EPSDetachIndication   uint8 = 17
	EPSDetachAck          uint8 = 18
	IMSIDetachIndication  uint8 = 19
	IMSIDetachAck         uint8 = 20
	ResetIndication       uint8 = 21
	ResetAck              uint8 = 22
	ServiceAbortRequest   uint8 = 23
	MOCSFBIndication      uint8 = 24
	MMInformationRequest  uint8 = 26
	ReleaseRequest        uint8 = 27
	Status                uint8 = 29
	UEUnreachable         uint8 = 31
)

var names = map[uint8]string{
	PagingRequest: "PAGING-REQUEST", PagingReject: "PAGING-REJECT", ServiceRequest: "SERVICE-REQUEST",
	DownlinkUnitdata: "DOWNLINK-UNITDATA", UplinkUnitdata: "UPLINK-UNITDATA", LocationUpdateRequest: "LOCATION-UPDATE-REQUEST",
	LocationUpdateAccept: "LOCATION-UPDATE-ACCEPT", LocationUpdateReject: "LOCATION-UPDATE-REJECT",
	TMSIReallocComplete: "TMSI-REALLOCATION-COMPLETE", AlertRequest: "ALERT-REQUEST", AlertAck: "ALERT-ACK",
	AlertReject: "ALERT-REJECT", UEActivityIndication: "UE-ACTIVITY-INDICATION", EPSDetachIndication: "EPS-DETACH-INDICATION",
	EPSDetachAck: "EPS-DETACH-ACK", IMSIDetachIndication: "IMSI-DETACH-INDICATION", IMSIDetachAck: "IMSI-DETACH-ACK",
	ResetIndication: "RESET-INDICATION", ResetAck: "RESET-ACK", ServiceAbortRequest: "SERVICE-ABORT-REQUEST",
	MOCSFBIndication: "MO-CSFB-INDICATION", MMInformationRequest: "MM-INFORMATION-REQUEST", ReleaseRequest: "RELEASE-REQUEST",
	Status: "STATUS", UEUnreachable: "UE-UNREACHABLE",
}

// Name returns the message name.
func Name(t uint8) string {
	if n, ok := names[t]; ok {
		return "SGsAP-" + n
	}
	return fmt.Sprintf("SGsAP(%d)", t)
}

// Information element identifiers (TS 29.118 9.3).
const (
	IEIMSI               uint8 = 0x01
	IEVLRName            uint8 = 0x02
	IETMSI               uint8 = 0x03
	IELAI                uint8 = 0x04
	IEChannelNeeded      uint8 = 0x05
	IEeMLPPPriority      uint8 = 0x06
	IETMSIStatus         uint8 = 0x07
	IESGsCause           uint8 = 0x08
	IEMMEName            uint8 = 0x09
	IEEPSLUType          uint8 = 0x0a
	IEGlobalCNId         uint8 = 0x0b
	IEMobileIdentity     uint8 = 0x0e
	IERejectCause        uint8 = 0x0f
	IEIMSIDetachEPS      uint8 = 0x10
	IEIMSIDetachNonEPS   uint8 = 0x11
	IEIMEISV             uint8 = 0x15
	IENASContainer       uint8 = 0x16
	IEMMInformation      uint8 = 0x17
	IEErroneousMessage   uint8 = 0x1b
	IECLI                uint8 = 0x1c
	IELCSClientIdentity  uint8 = 0x1d
	IELCSIndicator       uint8 = 0x1e
	IESSCode             uint8 = 0x1f
	IEServiceIndicator   uint8 = 0x20
	IEUETimeZone         uint8 = 0x21
	IEMSClassmark2       uint8 = 0x22
	IETAI                uint8 = 0x23
	IEECGI               uint8 = 0x24
	IEUEEMMMode          uint8 = 0x25
	IEAddPagingIndicator uint8 = 0x26
)

// Values used in IEs.
const (
	LUIMSIAttach uint8 = 1
	LUNormal     uint8 = 2

	ServiceCS  uint8 = 1
	ServiceSMS uint8 = 2

	// IMSI detach from EPS service type.
	DetachEPSNetwork    uint8 = 1
	DetachEPSUE         uint8 = 2
	DetachEPSNotAllowed uint8 = 3
	// IMSI detach from non-EPS service type.
	DetachNonEPSExplicit uint8 = 1
	DetachNonEPSCombined uint8 = 2
	DetachNonEPSImplicit uint8 = 3

	// SGs causes.
	CauseIMSIDetachedEPS       uint8 = 1
	CauseIMSIDetachedEPSNonEPS uint8 = 2
	CauseIMSIUnknown           uint8 = 3
	CauseIMSIDetachedNonEPS    uint8 = 4
	CauseUEUnreachable         uint8 = 6
	CauseIncompatibleState     uint8 = 7
	CauseMissingMandatory      uint8 = 8
	CauseMessageUnknown        uint8 = 12
	CauseMTCSFBRejected        uint8 = 13
	CauseUETempUnreachable     uint8 = 14
)

// IE is one TLV element.
type IE struct {
	Type  uint8
	Value []byte
}

// Message is an SGsAP message.
type Message struct {
	Type uint8
	IEs  []IE
}

// New builds a message.
func New(t uint8) *Message { return &Message{Type: t} }

// Add appends an element (empty values are skipped).
func (m *Message) Add(t uint8, v []byte) *Message {
	if v != nil {
		m.IEs = append(m.IEs, IE{Type: t, Value: v})
	}
	return m
}

// Get returns the first element of a type.
func (m *Message) Get(t uint8) []byte {
	for _, ie := range m.IEs {
		if ie.Type == t {
			return ie.Value
		}
	}
	return nil
}

// U8 returns a one-octet element.
func (m *Message) U8(t uint8) (uint8, bool) {
	if v := m.Get(t); len(v) >= 1 {
		return v[0], true
	}
	return 0, false
}

// Marshal encodes the message.
func (m *Message) Marshal() []byte {
	b := []byte{m.Type}
	for _, ie := range m.IEs {
		b = append(b, ie.Type, byte(len(ie.Value)))
		b = append(b, ie.Value...)
	}
	return b
}

// ErrMalformed reports an undecodable message.
var ErrMalformed = errors.New("sgsap: malformed message")

// Parse decodes a message.
func Parse(b []byte) (*Message, error) {
	if len(b) < 1 {
		return nil, ErrMalformed
	}
	m := &Message{Type: b[0]}
	for i := 1; i < len(b); {
		if i+2 > len(b) || i+2+int(b[i+1]) > len(b) {
			return nil, ErrMalformed
		}
		n := int(b[i+1])
		m.IEs = append(m.IEs, IE{Type: b[i], Value: append([]byte(nil), b[i+2:i+2+n]...)})
		i += 2 + n
	}
	return m, nil
}

// IMSI returns the IMSI carried by the message.
func (m *Message) IMSI() string { return DecodeIMSI(m.Get(IEIMSI)) }

// EncodeIMSI encodes the IMSI element value (TS 24.008 mobile identity
// digits without the type, as in TS 29.118 9.4.6).
func EncodeIMSI(imsi string) []byte {
	odd := len(imsi)%2 == 1
	first := byte(0x01)
	if odd {
		first |= 0x08
	}
	out := []byte{(imsi[0]-'0')<<4 | first}
	for i := 1; i < len(imsi); i += 2 {
		lo := imsi[i] - '0'
		hi := byte(0x0f)
		if i+1 < len(imsi) {
			hi = imsi[i+1] - '0'
		}
		out = append(out, hi<<4|lo)
	}
	return out
}

// DecodeIMSI decodes the IMSI element value.
func DecodeIMSI(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteByte('0' + b[0]>>4)
	for _, x := range b[1:] {
		for _, d := range []byte{x & 0x0f, x >> 4} {
			if d > 9 {
				return sb.String()
			}
			sb.WriteByte('0' + d)
		}
	}
	return sb.String()
}

// EncodeName encodes a VLR or MME name FQDN as DNS labels (TS 23.003).
func EncodeName(fqdn string) []byte {
	var b []byte
	for _, l := range strings.Split(strings.TrimSuffix(fqdn, "."), ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return b
}

// DecodeName decodes a DNS-label FQDN.
func DecodeName(b []byte) string {
	var parts []string
	for i := 0; i < len(b); {
		n := int(b[i])
		if n == 0 || i+1+n > len(b) {
			break
		}
		parts = append(parts, string(b[i+1:i+1+n]))
		i += 1 + n
	}
	return strings.Join(parts, ".")
}

// MMEName returns the MME's SGs name (TS 23.003 19.4.2.4).
func MMEName(g ident.GUMMEI) string {
	mnc := g.PLMN.MNC()
	if len(mnc) == 2 {
		mnc = "0" + mnc
	}
	return fmt.Sprintf("mmec%02x.mmegi%04x.mme.epc.mnc%s.mcc%s.3gppnetwork.org", g.MMEC, g.MMEGI, mnc, g.PLMN.MCC())
}

// LAI is a location area identity.
type LAI struct {
	PLMN ident.PLMN
	LAC  uint16
}

// Bytes encodes the LAI (TS 24.008 10.5.1.3 value).
func (l LAI) Bytes() []byte {
	return append(append([]byte{}, l.PLMN[:]...), byte(l.LAC>>8), byte(l.LAC))
}

// String formats the LAI.
func (l LAI) String() string { return fmt.Sprintf("%s-%04x", l.PLMN, l.LAC) }

// ParseLAI decodes an LAI value.
func ParseLAI(b []byte) (LAI, bool) {
	if len(b) < 5 {
		return LAI{}, false
	}
	var l LAI
	copy(l.PLMN[:], b[:3])
	l.LAC = uint16(b[3])<<8 | uint16(b[4])
	return l, true
}

// TAI encodes a TAI element value.
func TAI(t ident.TAI) []byte {
	return append(append([]byte{}, t.PLMN[:]...), byte(t.TAC>>8), byte(t.TAC))
}

// ECGI encodes an E-CGI element value.
func ECGI(c ident.ECGI) []byte {
	return append(append([]byte{}, c.PLMN[:]...), byte(c.ECI>>24)&0x0f, byte(c.ECI>>16), byte(c.ECI>>8), byte(c.ECI))
}
