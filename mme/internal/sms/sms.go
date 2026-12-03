// Package sms implements the short message control protocol (CP) and relay
// protocol (RP) of 3GPP TS 24.011. The MME terminates both for SMS in MME
// (TS 23.272 annex C): CP-DATA, CP-ACK and CP-ERROR travel in NAS transport
// messages between the UE and the MME, and the RP layer is relayed to the
// SMS centre over SGd (TS 29.338).
package sms

import (
	"errors"
	"fmt"

	"lodestarnetworks.co.uk/mme/internal/ident"
)

// PD is the SMS protocol discriminator (TS 24.007 11.2.3.1.1).
const PD = 0x09

// CP message types (TS 24.011 8.1.3).
const (
	CPData  uint8 = 0x01
	CPAck   uint8 = 0x04
	CPError uint8 = 0x10
)

// CP causes (TS 24.011 8.1.4.2).
const (
	CPNetworkFailure   uint8 = 17
	CPCongestion       uint8 = 22
	CPInvalidTI        uint8 = 81
	CPSemanticError    uint8 = 95
	CPInvalidMandatory uint8 = 96
	CPTypeNonExistent  uint8 = 97
	CPNotCompatible    uint8 = 98
	CPProtocolError    uint8 = 111
)

// RP message types (TS 24.011 8.2.2): the low bit tells the direction
// (0 mobile to network, 1 network to mobile).
const (
	RPDataMS  uint8 = 0
	RPDataN   uint8 = 1
	RPAckMS   uint8 = 2
	RPAckN    uint8 = 3
	RPErrorMS uint8 = 4
	RPErrorN  uint8 = 5
	RPSMMA    uint8 = 6
)

// RP causes (TS 24.011 8.2.5.4).
const (
	RPUnassignedNumber        uint8 = 1
	RPOperatorBarring         uint8 = 8
	RPCallBarred              uint8 = 10
	RPTransferRejected        uint8 = 21
	RPMemoryExceeded          uint8 = 22
	RPDestinationOutOfService uint8 = 27
	RPUnidentifiedSubscriber  uint8 = 28
	RPFacilityRejected        uint8 = 29
	RPUnknownSubscriber       uint8 = 30
	RPNetworkOutOfOrder       uint8 = 38
	RPTemporaryFailure        uint8 = 41
	RPCongestion              uint8 = 42
	RPResourcesUnavailable    uint8 = 47
	RPNotSubscribed           uint8 = 50
	RPNotImplemented          uint8 = 69
	RPInvalidReference        uint8 = 81
	RPSemanticError           uint8 = 95
	RPInvalidMandatory        uint8 = 96
	RPTypeNonExistent         uint8 = 97
	RPNotCompatible           uint8 = 98
	RPIENonExistent           uint8 = 99
	RPProtocolError           uint8 = 111
	RPInterworking            uint8 = 127
)

const ieRPUserData = 0x41

// ErrMalformed reports an undecodable CP or RP message.
var ErrMalformed = errors.New("sms: malformed message")

// CP is one control protocol message.
type CP struct {
	TI     uint8 // transaction identifier value (0-6)
	ToOrig bool  // TI flag: set in messages sent to the side that allocated the TI
	Type   uint8
	RPDU   []byte // CP-DATA user data
	Cause  uint8  // CP-ERROR cause
}

// ParseCP decodes a CP message (the NAS message container of an UPLINK or
// DOWNLINK NAS TRANSPORT).
func ParseCP(b []byte) (*CP, error) {
	if len(b) < 2 || b[0]&0x0f != PD {
		return nil, ErrMalformed
	}
	c := &CP{TI: b[0] >> 4 & 7, ToOrig: b[0]&0x80 != 0, Type: b[1]}
	switch c.Type {
	case CPData:
		if len(b) < 3 || b[2] == 0 || len(b) < 3+int(b[2]) {
			return nil, ErrMalformed
		}
		c.RPDU = append([]byte(nil), b[3:3+int(b[2])]...)
	case CPError:
		if len(b) < 3 {
			return nil, ErrMalformed
		}
		c.Cause = b[2]
	case CPAck:
	default:
		return c, fmt.Errorf("sms: unknown CP message type %#02x", c.Type)
	}
	return c, nil
}

// Marshal encodes the message.
func (c *CP) Marshal() []byte {
	h := byte(PD) | (c.TI&7)<<4
	if c.ToOrig {
		h |= 0x80
	}
	b := []byte{h, c.Type}
	switch c.Type {
	case CPData:
		b = append(b, byte(len(c.RPDU)))
		b = append(b, c.RPDU...)
	case CPError:
		b = append(b, c.Cause)
	}
	return b
}

// Name returns the CP message name.
func (c *CP) Name() string {
	switch c.Type {
	case CPData:
		return "CP-DATA"
	case CPAck:
		return "CP-ACK"
	case CPError:
		return "CP-ERROR"
	}
	return fmt.Sprintf("CP(%#02x)", c.Type)
}

// RP is one relay protocol message.
type RP struct {
	MTI        uint8
	MR         uint8  // message reference
	OA, DA     []byte // RP-DATA originator and destination address values
	UserData   []byte // RP-DATA TPDU, or the optional RP-User-Data of RP-ACK and RP-ERROR
	Cause      uint8  // RP-ERROR cause
	Diagnostic []byte // RP-ERROR diagnostic field
}

// ParseRP decodes an RP message.
func ParseRP(b []byte) (*RP, error) {
	if len(b) < 2 {
		return nil, ErrMalformed
	}
	r := &RP{MTI: b[0] & 7, MR: b[1]}
	rest := b[2:]
	lv := func() ([]byte, bool) {
		if len(rest) < 1 || len(rest) < 1+int(rest[0]) {
			return nil, false
		}
		v := append([]byte(nil), rest[1:1+int(rest[0])]...)
		rest = rest[1+int(rest[0]):]
		return v, true
	}
	var ok bool
	switch r.MTI {
	case RPDataMS, RPDataN:
		if r.OA, ok = lv(); !ok {
			return nil, ErrMalformed
		}
		if r.DA, ok = lv(); !ok {
			return nil, ErrMalformed
		}
		if r.UserData, ok = lv(); !ok || len(r.UserData) == 0 {
			return nil, ErrMalformed
		}
	case RPAckMS, RPAckN:
		r.UserData = optionalUserData(rest)
	case RPErrorMS, RPErrorN:
		c, ok := lv()
		if !ok || len(c) == 0 {
			return nil, ErrMalformed
		}
		r.Cause, r.Diagnostic = c[0]&0x7f, c[1:]
		r.UserData = optionalUserData(rest)
	case RPSMMA:
	default:
		return r, fmt.Errorf("sms: unknown RP message type %d", r.MTI)
	}
	return r, nil
}

func optionalUserData(b []byte) []byte {
	if len(b) >= 2 && b[0] == ieRPUserData && len(b) >= 2+int(b[1]) && b[1] > 0 {
		return append([]byte(nil), b[2:2+int(b[1])]...)
	}
	return nil
}

// Marshal encodes the message.
func (r *RP) Marshal() []byte {
	b := []byte{r.MTI & 7, r.MR}
	switch r.MTI {
	case RPDataMS, RPDataN:
		for _, v := range [][]byte{r.OA, r.DA, r.UserData} {
			b = append(b, byte(len(v)))
			b = append(b, v...)
		}
	case RPAckMS, RPAckN:
		b = appendUserData(b, r.UserData)
	case RPErrorMS, RPErrorN:
		b = append(b, byte(1+len(r.Diagnostic)), r.Cause&0x7f)
		b = append(b, r.Diagnostic...)
		b = appendUserData(b, r.UserData)
	}
	return b
}

func appendUserData(b, ud []byte) []byte {
	if len(ud) == 0 {
		return b
	}
	b = append(b, ieRPUserData, byte(len(ud)))
	return append(b, ud...)
}

// Name returns the RP message name.
func (r *RP) Name() string {
	switch r.MTI {
	case RPDataMS, RPDataN:
		return "RP-DATA"
	case RPAckMS, RPAckN:
		return "RP-ACK"
	case RPErrorMS, RPErrorN:
		return "RP-ERROR"
	case RPSMMA:
		return "RP-SMMA"
	}
	return fmt.Sprintf("RP(%d)", r.MTI)
}

// Address encodes an E.164 number as an RP address value (TS 24.011
// 8.2.5.1): type of number international, numbering plan E.164 (0x91),
// then the digits in BCD.
func Address(digits string) []byte {
	if digits == "" {
		return nil
	}
	return append([]byte{0x91}, ident.EncodeTBCD(digits)...)
}

// Digits returns the number in an RP address value.
func Digits(addr []byte) string {
	if len(addr) < 2 {
		return ""
	}
	return ident.DecodeTBCD(addr[1:])
}

// SCAddress converts an RP address value to the SGd SC-Address encoding:
// the TBCD digits without the type of number octet (TS 29.338 5.3.3.1).
func SCAddress(addr []byte) []byte {
	if len(addr) < 2 {
		return nil
	}
	return append([]byte(nil), addr[1:]...)
}

// FromSCAddress converts an SGd SC-Address into an RP address value.
func FromSCAddress(sc []byte) []byte {
	if len(sc) == 0 {
		return nil
	}
	return append([]byte{0x91}, sc...)
}

// TPDUType returns the TP-Message-Type-Indicator of a TPDU sent by the UE
// (TS 23.040 9.2.3.1): 0 SMS-DELIVER-REPORT, 1 SMS-SUBMIT, 2 SMS-COMMAND.
func TPDUType(tpdu []byte) uint8 {
	if len(tpdu) == 0 {
		return 0xff
	}
	return tpdu[0] & 3
}
