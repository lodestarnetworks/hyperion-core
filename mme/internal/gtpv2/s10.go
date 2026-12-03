package gtpv2

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"

	"lodestarnetworks.co.uk/mme/internal/ident"
)

// S10 (MME-MME) and N26 (MME-AMF) message types (TS 29.274 Table 6.1-1).
const (
	IdentificationRequest                 uint8 = 128
	IdentificationResponse                uint8 = 129
	ContextRequest                        uint8 = 130
	ContextResponse                       uint8 = 131
	ContextAcknowledge                    uint8 = 132
	ForwardRelocationRequest              uint8 = 133
	ForwardRelocationResponse             uint8 = 134
	ForwardRelocationCompleteNotification uint8 = 135
	ForwardRelocationCompleteAck          uint8 = 136
	ForwardAccessContextNotification      uint8 = 137
	ForwardAccessContextAck               uint8 = 138
	RelocationCancelRequest               uint8 = 139
	RelocationCancelResponse              uint8 = 140
	ConfigurationTransferTunnel           uint8 = 141
)

func init() {
	for _, t := range []uint8{IdentificationResponse, ContextResponse, ForwardRelocationResponse,
		ForwardRelocationCompleteAck, ForwardAccessContextAck, RelocationCancelResponse} {
		responseTypes[t] = true
	}
	for t, n := range map[uint8]string{
		IdentificationRequest: "IdentificationRequest", IdentificationResponse: "IdentificationResponse",
		ContextRequest: "ContextRequest", ContextResponse: "ContextResponse", ContextAcknowledge: "ContextAcknowledge",
		ForwardRelocationRequest: "ForwardRelocationRequest", ForwardRelocationResponse: "ForwardRelocationResponse",
		ForwardRelocationCompleteNotification: "ForwardRelocationCompleteNotification",
		ForwardRelocationCompleteAck:          "ForwardRelocationCompleteAcknowledge",
		ForwardAccessContextNotification:      "ForwardAccessContextNotification",
		ForwardAccessContextAck:               "ForwardAccessContextAcknowledge",
		RelocationCancelRequest:               "RelocationCancelRequest", RelocationCancelResponse: "RelocationCancelResponse",
		ConfigurationTransferTunnel: "ConfigurationTransferTunnel",
	} {
		msgNames[t] = n
	}
}

// IsS10 reports whether a message type belongs to the S10/N26 interface.
func IsS10(t uint8) bool { return t >= IdentificationRequest && t <= ConfigurationTransferTunnel }

// IE types used on S10/N26.
const (
	IEMMContextEPS    uint8 = 107
	IEPDNConnection   uint8 = 109
	IEHopCounter      uint8 = 113
	IECompleteRequest uint8 = 116
	IEGUTI            uint8 = 117
	IEFContainer      uint8 = 118
	IESelectedPLMN    uint8 = 120
	IETargetID        uint8 = 121
	IEPortNumber      uint8 = 126
	IEIntegerNumber   uint8 = 187
	IESecRATUsage     uint8 = 201
)

// Change Notification (used for secondary RAT usage reporting on S11).
const (
	ChangeNotificationRequest  uint8 = 38
	ChangeNotificationResponse uint8 = 39
)

// SecondaryRATUsage encodes a Secondary RAT Usage Data Report IE (8.132)
// addressed to both SGW and PGW for charging.
func SecondaryRATUsage(ebi uint8, unlicensed bool, start, end uint32, dl, ul uint64) *IE {
	t := byte(0)
	if unlicensed {
		t = 1
	}
	b := []byte{0x03, t, ebi & 0x0f}
	b = binary.BigEndian.AppendUint32(b, start)
	b = binary.BigEndian.AppendUint32(b, end)
	b = binary.BigEndian.AppendUint64(b, dl)
	b = binary.BigEndian.AppendUint64(b, ul)
	return Raw(IESecRATUsage, 0, b)
}

// Complete Request Message types (8.46).
const (
	CompleteAttachRequest uint8 = 0
	CompleteTAURequest    uint8 = 1
)

// F-Container types (8.48).
const (
	ContainerUTRAN  uint8 = 1
	ContainerBSS    uint8 = 2
	ContainerEUTRAN uint8 = 3
	ContainerENDC   uint8 = 5
)

// F-Cause types (8.49), matching the S1AP Cause CHOICE.
const (
	FCauseRadioNetwork uint8 = 0
	FCauseTransport    uint8 = 1
	FCauseNAS          uint8 = 2
	FCauseProtocol     uint8 = 3
	FCauseMisc         uint8 = 4
)

// Target Identification types (8.51).
const (
	TargetRNC         uint8 = 0
	TargetMacroENB    uint8 = 1
	TargetCell        uint8 = 2
	TargetHomeENB     uint8 = 3
	TargetExtMacroENB uint8 = 4
	TargetGNB         uint8 = 5
	TargetMacroNgENB  uint8 = 6
	TargetExtNgENB    uint8 = 7
	TargetEnGNB       uint8 = 8
)

// More cause values used on S10.
const (
	CauseIMSINotKnown           uint8 = 96
	CauseRelocationFailure      uint8 = 81
	CauseDataFwdNotSupported    uint8 = 106
	CauseInvalidPeer            uint8 = 109
	CauseTargetAccessRestricted uint8 = 117
)

// Indication flag bits used by the MME (8.12), as octet index and mask.
var (
	FlagSGWCI   = [2]uint8{0, 0x01} // SGW change indication
	FlagOI      = [2]uint8{0, 0x08} // operation indication
	FlagDFI     = [2]uint8{0, 0x10} // direct forwarding indication
	FlagHI      = [2]uint8{0, 0x20} // handover indication
	FlagDAF     = [2]uint8{0, 0x80} // dual address bearer flag
	FlagSI      = [2]uint8{1, 0x02} // scope indication
	FlagCFSI    = [2]uint8{1, 0x20} // change F-TEID support indication
	FlagUIMSI   = [2]uint8{1, 0x40} // unauthenticated IMSI
	Flag5GSIWK  = [2]uint8{6, 0x20} // 5GS interworking indication
	Flag5GSNN26 = [2]uint8{6, 0x80} // 5GS interworking without N26 indication
)

// Flags builds an Indication IE with the given flags set.
func Flags(flags ...[2]uint8) *IE {
	var o [8]byte
	n := 2
	for _, f := range flags {
		o[f[0]] |= f[1]
		if int(f[0])+1 > n {
			n = int(f[0]) + 1
		}
	}
	return Indication(o[:n]...)
}

// HasFlag reports whether an Indication IE has a flag set.
func HasFlag(ie *IE, f [2]uint8) bool {
	return ie != nil && int(f[0]) < len(ie.Data) && ie.Data[f[0]]&f[1] != 0
}

// GUTI encodes a GUTI IE (8.44).
func GUTI(g ident.GUTI) *IE {
	b := append([]byte{}, g.PLMN[:]...)
	b = binary.BigEndian.AppendUint16(b, g.MMEGI)
	b = append(b, g.MMEC)
	b = binary.BigEndian.AppendUint32(b, g.MTMSI)
	return Raw(IEGUTI, 0, b)
}

// ParseGUTI decodes a GUTI IE.
func ParseGUTI(ie *IE) (ident.GUTI, error) {
	if ie == nil || len(ie.Data) < 10 {
		return ident.GUTI{}, errors.New("gtpv2: bad GUTI IE")
	}
	var g ident.GUTI
	copy(g.PLMN[:], ie.Data[:3])
	g.MMEGI = binary.BigEndian.Uint16(ie.Data[3:])
	g.MMEC = ie.Data[5]
	g.MTMSI = binary.BigEndian.Uint32(ie.Data[6:])
	return g, nil
}

// CompleteRequest encodes a Complete Request Message IE (8.46).
func CompleteRequest(typ uint8, nasPDU []byte) *IE {
	return Raw(IECompleteRequest, 0, append([]byte{typ}, nasPDU...))
}

// ParseCompleteRequest decodes a Complete Request Message IE.
func ParseCompleteRequest(ie *IE) (uint8, []byte, bool) {
	if ie == nil || len(ie.Data) < 2 {
		return 0, nil, false
	}
	return ie.Data[0], ie.Data[1:], true
}

// FContainer encodes an F-Container IE (8.48).
func FContainer(inst, typ uint8, data []byte) *IE {
	return Raw(IEFContainer, inst, append([]byte{typ & 0x0f}, data...))
}

// ParseFContainer decodes an F-Container IE.
func ParseFContainer(ie *IE) (uint8, []byte, bool) {
	if ie == nil || len(ie.Data) < 2 {
		return 0, nil, false
	}
	return ie.Data[0] & 0x0f, ie.Data[1:], true
}

// FCause encodes an F-Cause IE (8.49) carrying an S1AP cause.
func FCause(inst, typ, value uint8) *IE { return Raw(IEFCause, inst, []byte{typ & 0x0f, value}) }

// ParseFCause decodes an F-Cause IE.
func ParseFCause(ie *IE) (uint8, uint8, bool) {
	if ie == nil || len(ie.Data) < 2 {
		return 0, 0, false
	}
	return ie.Data[0] & 0x0f, ie.Data[1], true
}

// PLMNID encodes a PLMN ID IE (8.50), e.g. the Selected PLMN ID.
func PLMNID(inst uint8, p ident.PLMN) *IE { return Raw(IESelectedPLMN, inst, p[:]) }

// IPAddress encodes an IP Address IE (8.9).
func IPAddress(inst uint8, ip net.IP) *IE {
	if v4 := ip.To4(); v4 != nil {
		return Raw(IEIPAddress, inst, v4)
	}
	return Raw(IEIPAddress, inst, ip.To16())
}

// ParseIP decodes an IP Address IE.
func ParseIP(ie *IE) net.IP {
	if ie == nil || (len(ie.Data) != 4 && len(ie.Data) != 16) {
		return nil
	}
	return append(net.IP(nil), ie.Data...)
}

// TargetID is a Target Identification (8.51).
type TargetID struct {
	Type  uint8
	PLMN  ident.PLMN
	ID    uint32 // eNB / gNB / ng-eNB identifier
	IDLen uint8  // gNB ID length in bits (22..32)
	TAC   uint32 // 16-bit EPS TAC or 24-bit 5GS TAC
}

// IE encodes the Target Identification.
func (t TargetID) IE() *IE {
	b := []byte{t.Type}
	b = append(b, t.PLMN[:]...)
	switch t.Type {
	case TargetMacroENB, TargetMacroNgENB:
		b = append(b, byte(t.ID>>16)&0x0f, byte(t.ID>>8), byte(t.ID))
	case TargetHomeENB:
		b = binary.BigEndian.AppendUint32(b, t.ID&0x0fffffff)
	case TargetExtMacroENB, TargetExtNgENB:
		b = append(b, byte(t.ID>>16)&0x1f, byte(t.ID>>8), byte(t.ID))
	case TargetGNB, TargetEnGNB:
		b = append(b, t.IDLen&0x3f)
		b = binary.BigEndian.AppendUint32(b, t.ID)
	}
	if t.Type >= TargetGNB {
		b = append(b, byte(t.TAC>>16), byte(t.TAC>>8), byte(t.TAC))
	} else {
		b = binary.BigEndian.AppendUint16(b, uint16(t.TAC))
	}
	return Raw(IETargetID, 0, b)
}

// ParseTargetID decodes a Target Identification IE.
func ParseTargetID(ie *IE) (TargetID, error) {
	var t TargetID
	if ie == nil || len(ie.Data) < 4 {
		return t, errors.New("gtpv2: bad Target Identification")
	}
	d := ie.Data
	t.Type = d[0]
	copy(t.PLMN[:], d[1:4])
	r := d[4:]
	need := func(n int) bool { return len(r) >= n }
	switch t.Type {
	case TargetMacroENB, TargetMacroNgENB, TargetExtMacroENB, TargetExtNgENB:
		if !need(3) {
			return t, errors.New("gtpv2: short Target Identification")
		}
		mask := uint32(0x0fffff)
		if t.Type == TargetExtMacroENB || t.Type == TargetExtNgENB {
			mask = 0x1fffff
		}
		t.ID = (uint32(r[0])<<16 | uint32(r[1])<<8 | uint32(r[2])) & mask
		r = r[3:]
	case TargetHomeENB:
		if !need(4) {
			return t, errors.New("gtpv2: short Target Identification")
		}
		t.ID = binary.BigEndian.Uint32(r) & 0x0fffffff
		r = r[4:]
	case TargetGNB, TargetEnGNB:
		if !need(5) {
			return t, errors.New("gtpv2: short Target Identification")
		}
		t.IDLen = r[0] & 0x3f
		t.ID = binary.BigEndian.Uint32(r[1:])
		r = r[5:]
	default:
		return t, fmt.Errorf("gtpv2: unsupported target type %d", t.Type)
	}
	switch {
	case t.Type >= TargetGNB && len(r) >= 3:
		t.TAC = uint32(r[0])<<16 | uint32(r[1])<<8 | uint32(r[2])
	case t.Type < TargetGNB && len(r) >= 2:
		t.TAC = uint32(binary.BigEndian.Uint16(r))
	default:
		return t, errors.New("gtpv2: Target Identification without TAC")
	}
	return t, nil
}

// Quadruplet is an EPS authentication vector held in an MM Context.
type Quadruplet struct {
	RAND, XRES, AUTN, KASME []byte
}

// MMContext is the "MM Context (EPS Security Context, Quadruplets and
// Quintuplets)" IE (8.38): the NAS security context and the UE parameters
// handed between MMEs (S10) or between MME and AMF (N26).
type MMContext struct {
	KSI         uint8
	IntAlg      uint8 // used NAS integrity algorithm (EIA0..EIA7)
	EncAlg      uint8 // used NAS cipher (EEA0..EEA7)
	DLCount     uint32
	ULCount     uint32
	KASME       []byte
	Quadruplets []Quadruplet
	DRX         []byte // 2 octets or nil
	NH          []byte // 32 octets or nil
	NCC         uint8
	SubAMBRUL   uint32 // kbps; sent when either direction is non-zero
	SubAMBRDL   uint32
	UsedAMBRUL  uint32
	UsedAMBRDL  uint32
	UENetCap    []byte
	MSNetCap    []byte
	MEI         []byte // TBCD as in the MEI IE
	AccessRestr uint8
	VDP         []byte // voice domain preference and UE's usage setting
	AddSecCap   []byte // UE additional security capability (5G algorithms, TS 24.301 9.9.3.53)
}

const securityModeEPS = 4

// IE encodes the MM Context.
func (c *MMContext) IE(inst uint8) *IE {
	o5 := byte(securityModeEPS<<5) | c.KSI&7
	if len(c.NH) == 32 {
		o5 |= 0x10
	}
	if len(c.DRX) == 2 {
		o5 |= 0x08
	}
	nq := min(len(c.Quadruplets), 4)
	o6 := byte(nq&7) << 2
	if c.UsedAMBRUL != 0 || c.UsedAMBRDL != 0 {
		o6 |= 0x02
	}
	o7 := (c.IntAlg&7)<<4 | c.EncAlg&0x0f
	if c.SubAMBRUL != 0 || c.SubAMBRDL != 0 {
		o7 |= 0x80
	}
	b := []byte{o5, o6, o7}
	b = append(b, byte(c.DLCount>>16), byte(c.DLCount>>8), byte(c.DLCount))
	b = append(b, byte(c.ULCount>>16), byte(c.ULCount>>8), byte(c.ULCount))
	k := make([]byte, 32)
	copy(k, c.KASME)
	b = append(b, k...)
	for _, q := range c.Quadruplets[:nq] {
		b = append(b, q.RAND...)
		b = append(b, byte(len(q.XRES)))
		b = append(b, q.XRES...)
		b = append(b, byte(len(q.AUTN)))
		b = append(b, q.AUTN...)
		b = append(b, q.KASME...)
	}
	if o5&0x08 != 0 {
		b = append(b, c.DRX...)
	}
	if o5&0x10 != 0 {
		b = append(b, c.NH...)
		b = append(b, c.NCC&7)
	}
	if o7&0x80 != 0 {
		b = binary.BigEndian.AppendUint32(b, c.SubAMBRUL)
		b = binary.BigEndian.AppendUint32(b, c.SubAMBRDL)
	}
	if o6&0x02 != 0 {
		b = binary.BigEndian.AppendUint32(b, c.UsedAMBRUL)
		b = binary.BigEndian.AppendUint32(b, c.UsedAMBRDL)
	}
	lv := func(v []byte) {
		b = append(b, byte(len(v)))
		b = append(b, v...)
	}
	lv(c.UENetCap)
	lv(c.MSNetCap)
	lv(c.MEI)
	b = append(b, c.AccessRestr)
	if len(c.VDP) > 0 || len(c.AddSecCap) > 0 {
		lv(c.VDP)
		b = append(b, 0, 0) // UE radio capability for paging
		b = append(b, 0)    // extended access restriction data
		lv(c.AddSecCap)
		b = append(b, 0) // UE NR security capability
	}
	return Raw(IEMMContextEPS, inst, b)
}

// ParseMMContext decodes an EPS MM Context IE.
func ParseMMContext(ie *IE) (*MMContext, error) {
	bad := errors.New("gtpv2: malformed MM Context")
	if ie == nil {
		return nil, errors.New("gtpv2: MM Context missing")
	}
	d := ie.Data
	if len(d) < 45 {
		return nil, bad
	}
	if d[0]>>5 != securityModeEPS {
		return nil, fmt.Errorf("gtpv2: MM Context security mode %d is not EPS", d[0]>>5)
	}
	c := &MMContext{KSI: d[0] & 7, IntAlg: d[2] >> 4 & 7, EncAlg: d[2] & 0x0f}
	nhi, drxi := d[0]&0x10 != 0, d[0]&0x08 != 0
	nqui, nqua := int(d[1]>>5), int(d[1]>>2&7)
	uambri, sambri := d[1]&0x02 != 0, d[2]&0x80 != 0
	c.DLCount = uint32(d[3])<<16 | uint32(d[4])<<8 | uint32(d[5])
	c.ULCount = uint32(d[6])<<16 | uint32(d[7])<<8 | uint32(d[8])
	c.KASME = append([]byte(nil), d[9:41]...)
	r := d[41:]
	take := func(n int) []byte {
		if n < 0 || len(r) < n {
			r = nil
			return nil
		}
		v := r[:n:n]
		r = r[n:]
		return v
	}
	for i := 0; i < nqua; i++ {
		q := Quadruplet{RAND: take(16)}
		x := take(1)
		if x == nil {
			return nil, bad
		}
		q.XRES = take(int(x[0]))
		a := take(1)
		if a == nil {
			return nil, bad
		}
		q.AUTN = take(int(a[0]))
		q.KASME = take(32)
		if q.KASME == nil {
			return nil, bad
		}
		c.Quadruplets = append(c.Quadruplets, q)
	}
	for i := 0; i < nqui; i++ { // skip quintuplets: RAND, XRES, CK, IK, AUTN
		take(16)
		x := take(1)
		if x == nil {
			return nil, bad
		}
		take(int(x[0]) + 32)
		a := take(1)
		if a == nil {
			return nil, bad
		}
		take(int(a[0]))
	}
	if drxi {
		if c.DRX = take(2); c.DRX == nil {
			return nil, bad
		}
	}
	if nhi {
		if c.NH = take(32); c.NH == nil {
			return nil, bad
		}
		n := take(1)
		if n == nil {
			return nil, bad
		}
		c.NCC = n[0] & 7
	}
	if sambri {
		v := take(8)
		if v == nil {
			return nil, bad
		}
		c.SubAMBRUL, c.SubAMBRDL = binary.BigEndian.Uint32(v), binary.BigEndian.Uint32(v[4:])
	}
	if uambri {
		v := take(8)
		if v == nil {
			return nil, bad
		}
		c.UsedAMBRUL, c.UsedAMBRDL = binary.BigEndian.Uint32(v), binary.BigEndian.Uint32(v[4:])
	}
	lv := func() []byte {
		n := take(1)
		if n == nil {
			return nil
		}
		return append([]byte(nil), take(int(n[0]))...)
	}
	c.UENetCap = lv()
	c.MSNetCap = lv()
	c.MEI = lv()
	if a := take(1); a != nil {
		c.AccessRestr = a[0]
	}
	if len(r) > 0 {
		c.VDP = lv()
		if p := take(2); p != nil {
			take(int(binary.BigEndian.Uint16(p)))
		}
		lv() // extended access restriction data
		c.AddSecCap = lv()
	}
	return c, nil
}

// BearerContext is an EPS bearer inside a PDN Connection IE (Table 7.3.1-3).
type BearerContext struct {
	EBI  uint8
	TFT  []byte
	SGWU *FTEID // SGW S1-U (instance 0)
	PGWU *FTEID // PGW S5/S8-U (instance 1)
	QoS  BearerQoS
}

// PDNConnection is the grouped PDN Connection IE (Table 7.3.1-2).
type PDNConnection struct {
	APN            string
	APNRestriction uint8
	SelectionMode  uint8
	IPv4           net.IP
	IPv6           net.IP
	LinkedEBI      uint8
	PGWC           FTEID
	Bearers        []BearerContext
	AMBRUL, AMBRDL uint32
	ChargingChars  []byte
	PDNType        uint8
}

// IE encodes the PDN Connection.
func (p *PDNConnection) IE(inst uint8) *IE {
	ies := []*IE{APN(p.APN), U8IE(IEAPNRestriction, 0, p.APNRestriction), U8IE(IESelectionMode, 0, p.SelectionMode&3)}
	if v4 := p.IPv4.To4(); v4 != nil {
		ies = append(ies, IPAddress(0, v4))
	}
	if p.IPv6 != nil && p.IPv6.To4() == nil {
		ies = append(ies, IPAddress(1, p.IPv6))
	}
	ies = append(ies, EBI(0, p.LinkedEBI), p.PGWC.IE(0))
	for _, b := range p.Bearers {
		ch := []*IE{EBI(0, b.EBI)}
		if len(b.TFT) > 0 {
			ch = append(ch, Raw(IEBearerTFT, 0, b.TFT))
		}
		if b.SGWU != nil {
			ch = append(ch, b.SGWU.IE(0))
		}
		if b.PGWU != nil {
			ch = append(ch, b.PGWU.IE(1))
		}
		ch = append(ch, b.QoS.IE())
		ies = append(ies, Grouped(IEBearerContext, 0, ch...))
	}
	ies = append(ies, AMBR(p.AMBRUL, p.AMBRDL))
	if len(p.ChargingChars) == 2 {
		ies = append(ies, ChargingCharacteristics(p.ChargingChars))
	}
	if p.PDNType != 0 {
		ies = append(ies, U8IE(IEPDNType, 0, p.PDNType&7))
	}
	return Grouped(IEPDNConnection, inst, ies...)
}

// ParsePDNConnection decodes a PDN Connection IE.
func ParsePDNConnection(ie *IE) (*PDNConnection, error) {
	if ie == nil {
		return nil, errors.New("gtpv2: PDN Connection missing")
	}
	ch := ie.Children()
	p := &PDNConnection{APN: DecodeAPN(FindIE(ch, IEAPN, 0).DataOrNil())}
	if x := FindIE(ch, IEAPNRestriction, 0); x != nil {
		p.APNRestriction = x.U8()
	}
	if x := FindIE(ch, IESelectionMode, 0); x != nil {
		p.SelectionMode = x.U8() & 3
	}
	p.IPv4 = ParseIP(FindIE(ch, IEIPAddress, 0))
	p.IPv6 = ParseIP(FindIE(ch, IEIPAddress, 1))
	ebi := FindIE(ch, IEEBI, 0)
	f, err := ParseFTEID(FindIE(ch, IEFTEID, 0))
	if ebi == nil || err != nil {
		return nil, errors.New("gtpv2: PDN Connection without linked EBI or PGW F-TEID")
	}
	p.LinkedEBI, p.PGWC = ebi.U8()&0x0f, f
	p.AMBRUL, p.AMBRDL = ParseAMBR(FindIE(ch, IEAMBR, 0))
	if x := FindIE(ch, IEChargingCharacteristics, 0); x != nil {
		p.ChargingChars = x.Data
	}
	if x := FindIE(ch, IEPDNType, 0); x != nil {
		p.PDNType = x.U8() & 7
	}
	for _, bc := range FindAllIE(ch, IEBearerContext, 0) {
		bch := bc.Children()
		e := FindIE(bch, IEEBI, 0)
		q, err := ParseBearerQoS(FindIE(bch, IEBearerQoS, 0))
		if e == nil || err != nil {
			return nil, errors.New("gtpv2: bearer context without EBI or QoS")
		}
		b := BearerContext{EBI: e.U8() & 0x0f, QoS: q}
		if t := FindIE(bch, IEBearerTFT, 0); t != nil {
			b.TFT = t.Data
		}
		if f, err := ParseFTEID(FindIE(bch, IEFTEID, 0)); err == nil {
			b.SGWU = &f
		}
		if f, err := ParseFTEID(FindIE(bch, IEFTEID, 1)); err == nil {
			b.PGWU = &f
		}
		p.Bearers = append(p.Bearers, b)
	}
	return p, nil
}
