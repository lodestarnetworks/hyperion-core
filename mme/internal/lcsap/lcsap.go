// Package lcsap implements the positioning protocols the MME speaks or
// relays: LCS-AP (3GPP TS 29.171) on SLs towards an E-SMLC, the framing of
// LPPa (TS 36.455) used between the E-SMLC and eNodeBs, and the GAD shapes
// of TS 23.032 used to report a location estimate.
package lcsap

import (
	"errors"
	"fmt"

	"lodestarnetworks.co.uk/mme/internal/aper"
	"lodestarnetworks.co.uk/mme/internal/ident"
)

// SCTP port and payload protocol identifier (TS 29.171 7.1).
const (
	Port = 9082
	PPID = 29
)

// PDU types.
const (
	Initiating   uint8 = 0
	Successful   uint8 = 1
	Unsuccessful uint8 = 2
)

// Criticality values.
const (
	Reject uint8 = 0
	Ignore uint8 = 1
)

// Procedure codes.
const (
	ProcLocationService          uint8 = 0
	ProcConnectionOrientedInfo   uint8 = 1
	ProcConnectionlessInfo       uint8 = 2
	ProcLocationAbort            uint8 = 3
	ProcReset                    uint8 = 4
	ProcCipheringKeyDataDelivery uint8 = 5
)

// IE identifiers.
const (
	IDAccuracyFulfillment uint16 = 0
	IDAPDU                uint16 = 1
	IDCorrelationID       uint16 = 2
	IDECGI                uint16 = 4
	IDIncludeVelocity     uint16 = 5
	IDIMEI                uint16 = 6
	IDIMSI                uint16 = 7
	IDLCSClientType       uint16 = 8
	IDLCSPriority         uint16 = 9
	IDLCSQoS              uint16 = 10
	IDLCSCause            uint16 = 11
	IDLocationEstimate    uint16 = 12
	IDLocationType        uint16 = 13
	IDPayloadType         uint16 = 15
	IDPositioningData     uint16 = 16
	IDUEPositioningCap    uint16 = 20
	IDVelocityEstimate    uint16 = 21
	IDRATType             uint16 = 27
)

// Payload types of connection oriented information.
const (
	PayloadLPP  = 0
	PayloadLPPa = 1
)

// LCS client types.
const (
	ClientEmergency       = 0
	ClientValueAdded      = 1
	ClientPLMNOperator    = 2
	ClientLawfulIntercept = 3
)

// IE is one protocol IE.
type IE struct {
	ID    uint16
	Crit  uint8
	Value []byte
}

// PDU is an LCS-AP PDU.
type PDU struct {
	Type uint8
	Code uint8
	Crit uint8
	IEs  []IE
}

// New builds a PDU.
func New(t, code, crit uint8) *PDU { return &PDU{Type: t, Code: code, Crit: crit} }

// Add appends an IE (nil values are skipped).
func (p *PDU) Add(id uint16, crit uint8, v []byte) *PDU {
	if v != nil {
		p.IEs = append(p.IEs, IE{ID: id, Crit: crit, Value: v})
	}
	return p
}

// Get returns the value of the first IE with the id.
func (p *PDU) Get(id uint16) []byte {
	for _, ie := range p.IEs {
		if ie.ID == id {
			return ie.Value
		}
	}
	return nil
}

// Name names the message.
func (p *PDU) Name() string {
	names := map[uint8]string{ProcLocationService: "Location", ProcConnectionOrientedInfo: "Connection-Oriented-Information",
		ProcConnectionlessInfo: "Connectionless-Information", ProcLocationAbort: "Location-Abort", ProcReset: "Reset"}
	n := names[p.Code]
	if n == "" {
		n = fmt.Sprintf("procedure %d", p.Code)
	}
	switch {
	case p.Code == ProcLocationService && p.Type == Initiating:
		return "Location-Request"
	case p.Code == ProcLocationService:
		return "Location-Response"
	}
	return n
}

// Encode serialises the PDU. Every LCS-AP message is a SEQUENCE of an IE
// container and an optional extension container, with an extension marker.
func (p *PDU) Encode() []byte {
	var body aper.Writer
	body.PutBit(false) // extension marker
	body.PutBit(false) // protocolExtensions absent
	body.PutConstrained(int64(len(p.IEs)), 0, 65535)
	for _, ie := range p.IEs {
		body.PutConstrained(int64(ie.ID), 0, 65535)
		body.PutConstrained(int64(ie.Crit), 0, 2)
		body.PutOpenType(ie.Value)
	}
	var w aper.Writer
	w.PutChoice(int(p.Type), 3, true)
	w.PutConstrained(int64(p.Code), 0, 255)
	w.PutConstrained(int64(p.Crit), 0, 2)
	w.PutOpenType(body.Finish())
	return w.Finish()
}

// ErrMalformed reports an undecodable PDU.
var ErrMalformed = errors.New("lcsap: malformed PDU")

// Decode parses an LCS-AP PDU.
func Decode(b []byte) (*PDU, error) {
	r := aper.NewReader(b)
	idx, ext, err := r.GetChoice(3, true)
	if err != nil || ext {
		return nil, ErrMalformed
	}
	code, err := r.GetConstrained(0, 255)
	if err != nil {
		return nil, err
	}
	crit, err := r.GetConstrained(0, 2)
	if err != nil {
		return nil, err
	}
	val, err := r.GetOpenType()
	if err != nil {
		return nil, err
	}
	p := &PDU{Type: uint8(idx), Code: uint8(code), Crit: uint8(crit)}
	vr := aper.NewReader(val)
	if _, err := vr.GetBit(); err != nil { // extension marker
		return nil, err
	}
	if _, err := vr.GetBit(); err != nil { // protocolExtensions present (ignored)
		return nil, err
	}
	n, err := vr.GetConstrained(0, 65535)
	if err != nil {
		return nil, err
	}
	for i := int64(0); i < n; i++ {
		id, err := vr.GetConstrained(0, 65535)
		if err != nil {
			return nil, err
		}
		c, err := vr.GetConstrained(0, 2)
		if err != nil {
			return nil, err
		}
		v, err := vr.GetOpenType()
		if err != nil {
			return nil, err
		}
		p.IEs = append(p.IEs, IE{ID: uint16(id), Crit: uint8(c), Value: v})
	}
	return p, nil
}

func enc(f func(w *aper.Writer)) []byte {
	var w aper.Writer
	f(&w)
	return w.Finish()
}

// ---- IE values ----

// EncCorrelationID encodes Correlation-ID (OCTET STRING (SIZE (4))).
func EncCorrelationID(id uint32) []byte {
	return enc(func(w *aper.Writer) {
		w.PutOctetString([]byte{byte(id >> 24), byte(id >> 16), byte(id >> 8), byte(id)}, 4, 4, false)
	})
}

// DecCorrelationID decodes Correlation-ID.
func DecCorrelationID(b []byte) (uint32, error) {
	o, err := aper.NewReader(b).GetOctetString(4, 4, false)
	if err != nil || len(o) != 4 {
		return 0, ErrMalformed
	}
	return uint32(o[0])<<24 | uint32(o[1])<<16 | uint32(o[2])<<8 | uint32(o[3]), nil
}

// EncLocationType encodes Location-Type: 0 geographic information,
// 1 assistance information.
func EncLocationType(t int) []byte {
	return enc(func(w *aper.Writer) { w.PutEnumerated(t, 2, true) })
}

// EncECGI encodes E-CGI.
func EncECGI(c ident.ECGI) []byte {
	return enc(func(w *aper.Writer) { putECGI(w, c) })
}

func putECGI(w *aper.Writer, c ident.ECGI) {
	w.PutBit(false) // extension marker
	w.PutBit(false) // iE-Extensions absent
	w.PutOctetString(c.PLMN[:], 3, 3, false)
	eci := c.ECI << 4
	w.PutBitString([]byte{byte(eci >> 24), byte(eci >> 16), byte(eci >> 8), byte(eci)}, 28, 28, 28, false)
}

// DecECGI decodes E-CGI.
func DecECGI(b []byte) (ident.ECGI, error) {
	r := aper.NewReader(b)
	return getECGI(r)
}

func getECGI(r *aper.Reader) (ident.ECGI, error) {
	var c ident.ECGI
	if _, err := r.GetBit(); err != nil {
		return c, err
	}
	opt, err := r.GetBit()
	if err != nil {
		return c, err
	}
	p, err := r.GetOctetString(3, 3, false)
	if err != nil {
		return c, err
	}
	copy(c.PLMN[:], p)
	bits, _, err := r.GetBitString(28, 28, false)
	if err != nil || len(bits) < 4 {
		return c, ErrMalformed
	}
	c.ECI = (uint32(bits[0])<<24 | uint32(bits[1])<<16 | uint32(bits[2])<<8 | uint32(bits[3])) >> 4
	if opt {
		if _, err := r.GetProtocolExtensionContainer(); err != nil {
			return c, err
		}
	}
	return c, nil
}

// EncLCSClientType encodes LCS-Client-Type.
func EncLCSClientType(t int) []byte {
	return enc(func(w *aper.Writer) { w.PutEnumerated(t, 8, true) })
}

// EncUEPositioningCapability encodes UE-Positioning-Capability.
func EncUEPositioningCapability(lpp bool) []byte {
	return enc(func(w *aper.Writer) {
		w.PutBit(false)
		w.PutBit(lpp)
	})
}

// EncIMSI encodes IMSI (TBCD, OCTET STRING (SIZE (3..8))).
func EncIMSI(imsi string) []byte {
	return enc(func(w *aper.Writer) { w.PutOctetString(ident.EncodeTBCD(imsi), 3, 8, false) })
}

// EncPayloadType encodes Payload-Type.
func EncPayloadType(t int) []byte {
	return enc(func(w *aper.Writer) { w.PutEnumerated(t, 2, true) })
}

// DecPayloadType decodes Payload-Type.
func DecPayloadType(b []byte) (int, error) {
	return aper.NewReader(b).GetEnumerated(2, true)
}

// EncAPDU encodes APDU (an unconstrained OCTET STRING).
func EncAPDU(b []byte) []byte {
	return enc(func(w *aper.Writer) { w.PutUnconstrainedOctets(b) })
}

// DecAPDU decodes APDU.
func DecAPDU(b []byte) ([]byte, error) {
	return aper.NewReader(b).GetUnconstrainedOctets()
}

// EncAccuracyFulfillment encodes Accuracy-Fulfillment-Indicator.
func EncAccuracyFulfillment(fulfilled bool) []byte {
	v := 1
	if fulfilled {
		v = 0
	}
	return enc(func(w *aper.Writer) { w.PutEnumerated(v, 2, true) })
}

// DecAccuracyFulfillment decodes Accuracy-Fulfillment-Indicator.
func DecAccuracyFulfillment(b []byte) (bool, error) {
	v, err := aper.NewReader(b).GetEnumerated(2, true)
	return v == 0, err
}

// EncLCSCauseUnspecified encodes LCS-Cause radio-Network-Layer unspecified.
func EncLCSCauseUnspecified() []byte {
	return enc(func(w *aper.Writer) {
		w.PutChoice(0, 4, false)
		w.PutEnumerated(0, 1, true)
	})
}

// Estimate is a location estimate: a point, optionally with an uncertainty
// circle (GAD shapes 0 and 1).
type Estimate struct {
	Latitude, Longitude float64
	Uncertainty         int // uncertainty code (TS 23.032 6.2), -1 for a plain point
}

func putCoordinates(w *aper.Writer, lat, lon float64) {
	south, la, lo := encodeLatLon(lat, lon)
	w.PutBit(false) // extension marker
	w.PutBit(false) // iE-Extensions absent
	if south {
		w.PutEnumerated(1, 2, false)
	} else {
		w.PutEnumerated(0, 2, false)
	}
	w.PutConstrained(int64(la), 0, 8388607)
	w.PutConstrained(int64(lo), -8388608, 8388607)
}

// EncGeographicalArea encodes Geographical-Area as a point or a point with
// uncertainty.
func EncGeographicalArea(e Estimate) []byte {
	return enc(func(w *aper.Writer) {
		if e.Uncertainty < 0 {
			w.PutChoice(0, 7, true)
			w.PutBit(false)
			w.PutBit(false)
			putCoordinates(w, e.Latitude, e.Longitude)
			return
		}
		w.PutChoice(1, 7, true)
		w.PutBit(false)
		w.PutBit(false)
		putCoordinates(w, e.Latitude, e.Longitude)
		w.PutConstrained(int64(min(e.Uncertainty, 127)), 0, 127)
	})
}

// ErrShape reports a location estimate shape this implementation cannot
// convert.
var ErrShape = errors.New("lcsap: location estimate shape not supported")

// DecGeographicalArea decodes a point or point with uncertainty.
func DecGeographicalArea(b []byte) (Estimate, error) {
	r := aper.NewReader(b)
	idx, ext, err := r.GetChoice(7, true)
	if err != nil {
		return Estimate{}, err
	}
	if ext || idx > 1 {
		return Estimate{}, ErrShape
	}
	if _, err := r.GetBit(); err != nil {
		return Estimate{}, err
	}
	opt, err := r.GetBit()
	if err != nil {
		return Estimate{}, err
	}
	if _, err := r.GetBit(); err != nil { // coordinates extension marker
		return Estimate{}, err
	}
	copt, err := r.GetBit()
	if err != nil {
		return Estimate{}, err
	}
	sign, err := r.GetEnumerated(2, false)
	if err != nil {
		return Estimate{}, err
	}
	la, err := r.GetConstrained(0, 8388607)
	if err != nil {
		return Estimate{}, err
	}
	lo, err := r.GetConstrained(-8388608, 8388607)
	if err != nil {
		return Estimate{}, err
	}
	if copt {
		if _, err := r.GetProtocolExtensionContainer(); err != nil {
			return Estimate{}, err
		}
	}
	e := Estimate{Uncertainty: -1}
	e.Latitude, e.Longitude = decodeLatLon(sign == 1, uint32(la), int32(lo))
	if idx == 1 {
		u, err := r.GetConstrained(0, 127)
		if err != nil {
			return Estimate{}, err
		}
		e.Uncertainty = int(u)
	}
	_ = opt
	return e, nil
}
