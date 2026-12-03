package nas

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode/utf16"

	"lodestarnetworks.co.uk/mme/internal/ident"
)

// Identity types. EPS mobile identity (24.301 9.9.3.12) uses IMSI=1,
// IMEI=3, GUTI=6; mobile identity (24.008 10.5.1.4) and Identity type 2 use
// IMSI=1, IMEI=2, IMEISV=3, TMSI=4.
const (
	IDIMSI    uint8 = 1
	IDIMEI    uint8 = 2
	IDIMEISV  uint8 = 3
	IDTMSI    uint8 = 4
	IDGUTI    uint8 = 6
	EPSIDIMEI uint8 = 3
)

// EMM causes (24.301 9.9.3.9).
const (
	EMMIMSIUnknownInHSS           uint8 = 2
	EMMIllegalUE                  uint8 = 3
	EMMIMEINotAccepted            uint8 = 5
	EMMIllegalME                  uint8 = 6
	EMMEPSNotAllowed              uint8 = 7
	EMMEPSAndNonEPSNotAllowed     uint8 = 8
	EMMUEIdentityNotDerived       uint8 = 9
	EMMImplicitlyDetached         uint8 = 10
	EMMPLMNNotAllowed             uint8 = 11
	EMMTANotAllowed               uint8 = 12
	EMMRoamingNotAllowedInTA      uint8 = 13
	EMMEPSNotAllowedInPLMN        uint8 = 14
	EMMNoSuitableCellsInTA        uint8 = 15
	EMMMSCNotReachable            uint8 = 16
	EMMNetworkFailure             uint8 = 17
	EMMCSDomainNotAvailable       uint8 = 18
	EMMESMFailure                 uint8 = 19
	EMMMACFailure                 uint8 = 20
	EMMSynchFailure               uint8 = 21
	EMMCongestion                 uint8 = 22
	EMMUESecurityCapMismatch      uint8 = 23
	EMMSecurityModeRejected       uint8 = 24
	EMMNonEPSAuthUnacceptable     uint8 = 26
	EMMServiceOptionNotAuthorized uint8 = 35
	EMMNoEPSBearerActivated       uint8 = 40
	EMMSevereNetworkFailure       uint8 = 42
	EMMSemanticallyIncorrect      uint8 = 95
	EMMInvalidMandatoryInfo       uint8 = 96
	EMMMsgTypeNonExistent         uint8 = 97
	EMMMsgNotCompatible           uint8 = 98
	EMMProtocolErrorUnspecified   uint8 = 111
)

// ESM causes (24.301 9.9.4.4).
const (
	ESMOperatorDeterminedBarring   uint8 = 8
	ESMInsufficientResources       uint8 = 26
	ESMUnknownAPN                  uint8 = 27
	ESMUnknownPDNType              uint8 = 28
	ESMUserAuthFailed              uint8 = 29
	ESMRejectedByGW                uint8 = 30
	ESMRejectedUnspecified         uint8 = 31
	ESMServiceOptionNotSupported   uint8 = 32
	ESMServiceOptionNotSubscribed  uint8 = 33
	ESMServiceOptionOutOfOrder     uint8 = 34
	ESMPTIAlreadyInUse             uint8 = 35
	ESMRegularDeactivation         uint8 = 36
	ESMQoSNotAccepted              uint8 = 37
	ESMNetworkFailure              uint8 = 38
	ESMReactivationRequested       uint8 = 39
	ESMInvalidEBI                  uint8 = 43
	ESMPTIMismatch                 uint8 = 47
	ESMLastPDNDisconnectNotAllowed uint8 = 49
	ESMPDNTypeIPv4Only             uint8 = 50
	ESMPDNTypeIPv6Only             uint8 = 51
	ESMSingleAddressBearersOnly    uint8 = 52
	ESMInfoNotReceived             uint8 = 53
	ESMPDNConnectionDoesNotExist   uint8 = 54
	ESMMultiplePDNSameAPN          uint8 = 55
	ESMCollision                   uint8 = 56
	ESMUnsupportedQCI              uint8 = 59
	ESMMaxBearersReached           uint8 = 65
	ESMInvalidPTI                  uint8 = 81
	ESMSemanticallyIncorrect       uint8 = 95
	ESMInvalidMandatoryInfo        uint8 = 96
	ESMMsgTypeNonExistent          uint8 = 97
	ESMProtocolErrorUnspecified    uint8 = 111
)

// PDN types.
const (
	PDNIPv4   uint8 = 1
	PDNIPv6   uint8 = 2
	PDNIPv4v6 uint8 = 3
	PDNNonIP  uint8 = 5
)

// MobileID is a decoded (EPS) mobile identity.
type MobileID struct {
	Type   uint8
	Digits string
	GUTI   ident.GUTI
	TMSI   uint32
}

func (m MobileID) String() string {
	switch m.Type {
	case IDGUTI:
		return "GUTI " + m.GUTI.String()
	case IDTMSI:
		return fmt.Sprintf("TMSI %08x", m.TMSI)
	}
	return m.Digits
}

func encodeDigitsID(d string, typ uint8) []byte {
	if d == "" {
		return []byte{0xf0 | typ}
	}
	out := []byte{(d[0]-'0')<<4 | typ}
	if len(d)%2 == 1 {
		out[0] |= 0x08
	}
	rest := d[1:]
	for i := 0; i < len(rest); i += 2 {
		lo := rest[i] - '0'
		hi := byte(0xf)
		if i+1 < len(rest) {
			hi = rest[i+1] - '0'
		}
		out = append(out, hi<<4|lo)
	}
	return out
}

func decodeDigitsID(b []byte) string {
	var sb strings.Builder
	if d := b[0] >> 4; d <= 9 {
		sb.WriteByte('0' + d)
	}
	for _, x := range b[1:] {
		if lo := x & 0xf; lo <= 9 {
			sb.WriteByte('0' + lo)
		}
		if hi := x >> 4; hi <= 9 {
			sb.WriteByte('0' + hi)
		}
	}
	return sb.String()
}

func encodeGUTI(g ident.GUTI) []byte {
	b := make([]byte, 11)
	b[0] = 0xf6
	copy(b[1:4], g.PLMN[:])
	binary.BigEndian.PutUint16(b[4:6], g.MMEGI)
	b[6] = g.MMEC
	binary.BigEndian.PutUint32(b[7:11], g.MTMSI)
	return b
}

// EncodeEPSMobileIDIMSI encodes an EPS mobile identity holding an IMSI.
func EncodeEPSMobileIDIMSI(imsi string) []byte { return encodeDigitsID(imsi, IDIMSI) }

// EncodeEPSMobileIDGUTI encodes an EPS mobile identity holding a GUTI.
func EncodeEPSMobileIDGUTI(g ident.GUTI) []byte { return encodeGUTI(g) }

// DecodeEPSMobileID decodes an EPS mobile identity.
func DecodeEPSMobileID(b []byte) (MobileID, error) {
	if len(b) < 1 {
		return MobileID{}, ErrTruncated
	}
	t := b[0] & 0x07
	switch t {
	case IDIMSI, EPSIDIMEI:
		typ := t
		if t == EPSIDIMEI {
			typ = IDIMEI
		}
		return MobileID{Type: typ, Digits: decodeDigitsID(b)}, nil
	case IDGUTI:
		if len(b) < 11 {
			return MobileID{}, ErrTruncated
		}
		var g ident.GUTI
		copy(g.PLMN[:], b[1:4])
		g.MMEGI = binary.BigEndian.Uint16(b[4:6])
		g.MMEC = b[6]
		g.MTMSI = binary.BigEndian.Uint32(b[7:11])
		return MobileID{Type: IDGUTI, GUTI: g}, nil
	}
	return MobileID{}, fmt.Errorf("nas: unsupported EPS identity type %d", t)
}

// EncodeMobileID encodes a 24.008 mobile identity holding digits (IMSI, IMEI, IMEISV).
func EncodeMobileID(digits string, typ uint8) []byte { return encodeDigitsID(digits, typ) }

// EncodeMobileIDTMSI encodes a 24.008 mobile identity holding a TMSI.
func EncodeMobileIDTMSI(tmsi uint32) []byte {
	b := []byte{0xf4, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[1:], tmsi)
	return b
}

// DecodeMobileID decodes a 24.008 mobile identity.
func DecodeMobileID(b []byte) (MobileID, error) {
	if len(b) < 1 {
		return MobileID{}, ErrTruncated
	}
	t := b[0] & 0x07
	switch t {
	case IDIMSI, IDIMEI, IDIMEISV:
		return MobileID{Type: t, Digits: decodeDigitsID(b)}, nil
	case IDTMSI:
		if len(b) < 5 {
			return MobileID{}, ErrTruncated
		}
		return MobileID{Type: IDTMSI, TMSI: binary.BigEndian.Uint32(b[1:5])}, nil
	case IDGUTI:
		return DecodeEPSMobileID(b)
	}
	return MobileID{}, fmt.Errorf("nas: unsupported identity type %d", t)
}

// EncodeTAIList encodes a tracking area identity list (24.301 9.9.3.33).
func EncodeTAIList(tais []ident.TAI) []byte {
	if len(tais) > 16 {
		tais = tais[:16]
	}
	var out []byte
	for i := 0; i < len(tais); {
		j := i
		for j < len(tais) && tais[j].PLMN == tais[i].PLMN && j-i < 16 {
			j++
		}
		out = append(out, byte(j-i-1)&0x1f)
		out = append(out, tais[i].PLMN[:]...)
		for k := i; k < j; k++ {
			out = append(out, byte(tais[k].TAC>>8), byte(tais[k].TAC))
		}
		i = j
	}
	return out
}

// DecodeTAIList decodes a tracking area identity list.
func DecodeTAIList(b []byte) ([]ident.TAI, error) {
	var out []ident.TAI
	for len(b) > 0 {
		typ := b[0] >> 5 & 0x3
		n := int(b[0]&0x1f) + 1
		b = b[1:]
		switch typ {
		case 0, 1:
			if len(b) < 3 {
				return nil, ErrTruncated
			}
			var p ident.PLMN
			copy(p[:], b[:3])
			b = b[3:]
			if typ == 0 {
				if len(b) < 2*n {
					return nil, ErrTruncated
				}
				for i := 0; i < n; i++ {
					out = append(out, ident.TAI{PLMN: p, TAC: binary.BigEndian.Uint16(b[2*i:])})
				}
				b = b[2*n:]
			} else {
				if len(b) < 2 {
					return nil, ErrTruncated
				}
				tac := binary.BigEndian.Uint16(b)
				for i := 0; i < n; i++ {
					out = append(out, ident.TAI{PLMN: p, TAC: tac + uint16(i)})
				}
				b = b[2:]
			}
		case 2:
			if len(b) < 5*n {
				return nil, ErrTruncated
			}
			for i := 0; i < n; i++ {
				var p ident.PLMN
				copy(p[:], b[5*i:5*i+3])
				out = append(out, ident.TAI{PLMN: p, TAC: binary.BigEndian.Uint16(b[5*i+3:])})
			}
			b = b[5*n:]
		default:
			return nil, errors.New("nas: reserved TAI list type")
		}
	}
	return out, nil
}

// EncodeTAI5 encodes a 5-octet TAI value (PLMN + TAC).
func EncodeTAI5(t ident.TAI) []byte {
	return []byte{t.PLMN[0], t.PLMN[1], t.PLMN[2], byte(t.TAC >> 8), byte(t.TAC)}
}

// GPRSTimer encodes a GPRS timer value (24.008 10.5.7.3). 0 = deactivated.
func GPRSTimer(d time.Duration) byte {
	s := int(d / time.Second)
	switch {
	case s <= 0:
		return 0xe0
	case s <= 62 && s%2 == 0:
		return byte(s / 2)
	case s%60 == 0 && s/60 <= 31:
		return 0x20 | byte(s/60)
	default:
		dh := (s + 359) / 360
		if dh > 31 {
			dh = 31
		}
		return 0x40 | byte(dh)
	}
}

// GPRSTimer3 encodes a GPRS timer 3 value (24.008 10.5.7.4a).
func GPRSTimer3(d time.Duration) byte {
	s := int64(d / time.Second)
	switch {
	case s <= 0:
		return 0xe0
	case s <= 62 && s%2 == 0:
		return 0x60 | byte(s/2)
	case s%30 == 0 && s/30 <= 31:
		return 0x80 | byte(s/30)
	case s%60 == 0 && s/60 <= 31:
		return 0xa0 | byte(s/60)
	case s%600 == 0 && s/600 <= 31:
		return byte(s / 600)
	case s%3600 == 0 && s/3600 <= 31:
		return 0x20 | byte(s/3600)
	case s%36000 == 0 && s/36000 <= 31:
		return 0x40 | byte(s/36000)
	default:
		h := (s + 3599) / 3600
		if h <= 31 {
			return 0x20 | byte(h)
		}
		return 0xc0 | byte(min((h+319)/320, 31))
	}
}

// DecodeGPRSTimer decodes a GPRS timer value.
func DecodeGPRSTimer(b byte) time.Duration {
	v := time.Duration(b & 0x1f)
	switch b >> 5 {
	case 0:
		return v * 2 * time.Second
	case 1:
		return v * time.Minute
	case 2:
		return v * 6 * time.Minute
	}
	return 0
}

// BitRate coding (24.008 10.5.6.5 / 24.301 9.9.4.2-3), rates in kbit/s.
func encRate(kbps uint64, ambr bool) (base, ext, ext2 byte) {
	switch {
	case kbps == 0:
		return 0xff, 0, 0
	case kbps <= 63:
		return byte(kbps), 0, 0
	case kbps <= 568:
		return byte(0x40 + (kbps-64)/8), 0, 0
	case kbps <= 8640:
		return byte(0x80 + (kbps-576)/64), 0, 0
	}
	base = 0xfe
	switch {
	case kbps <= 16000:
		return base, byte((kbps - 8600) / 100), 0
	case kbps <= 128000:
		return base, byte(0x4a + (kbps-16000)/1000), 0
	case kbps <= 256000:
		return base, byte(0xba + (kbps-128000)/2000), 0
	}
	ext = 0xfa
	if ambr {
		v := (kbps - 256000 + 128000) / 256000
		if v > 0xfe {
			v = 0xfe
		}
		if v == 0 {
			v = 1
		}
		return base, ext, byte(v)
	}
	switch {
	case kbps <= 500000:
		ext2 = byte((kbps - 256000) / 4000)
	case kbps <= 1500000:
		ext2 = byte(0x3d + (kbps-500000)/10000)
	default:
		v := 0xa1 + (kbps-1500000)/100000
		if v > 0xf6 {
			v = 0xf6
		}
		ext2 = byte(v)
	}
	return base, ext, ext2
}

func decRate(base, ext, ext2 byte, ambr bool) uint64 {
	var r uint64
	switch {
	case base == 0xff || base == 0:
		r = 0
	case base <= 0x3f:
		r = uint64(base)
	case base <= 0x7f:
		r = 64 + uint64(base-0x40)*8
	default:
		r = 576 + uint64(base-0x80)*64
	}
	if base == 0xfe && ext != 0 {
		switch {
		case ext <= 0x4a:
			r = 8600 + uint64(ext)*100
		case ext <= 0xba:
			r = 16000 + uint64(ext-0x4a)*1000
		default:
			r = 128000 + uint64(ext-0xba)*2000
		}
	}
	if ext == 0xfa && ext2 != 0 {
		if ambr {
			r = 256000 + uint64(ext2)*256000
		} else {
			switch {
			case ext2 <= 0x3d:
				r = 256000 + uint64(ext2)*4000
			case ext2 <= 0xa1:
				r = 500000 + uint64(ext2-0x3d)*10000
			default:
				r = 1500000 + uint64(ext2-0xa1)*100000
			}
		}
	}
	return r
}

// EPSQoS is the EPS quality of service IE (rates in kbit/s).
type EPSQoS struct {
	QCI                        uint8
	MBRUL, MBRDL, GBRUL, GBRDL uint64
}

// IsGBR reports whether QCI is a GBR class (1-4, 65-67, 75, 71-73, 82-85).
func IsGBR(qci uint8) bool {
	return (qci >= 1 && qci <= 4) || (qci >= 65 && qci <= 67) || (qci >= 71 && qci <= 76) || (qci >= 82 && qci <= 85)
}

// EncodeEPSQoS encodes the EPS QoS IE value.
func EncodeEPSQoS(q EPSQoS) []byte {
	if !IsGBR(q.QCI) && q.MBRDL == 0 && q.MBRUL == 0 {
		return []byte{q.QCI}
	}
	r := [4]uint64{q.MBRUL, q.MBRDL, q.GBRUL, q.GBRDL}
	var b, e, e2 [4]byte
	needExt, needExt2 := false, false
	for i, v := range r {
		b[i], e[i], e2[i] = encRate(v, false)
		needExt = needExt || e[i] != 0
		needExt2 = needExt2 || e2[i] != 0
	}
	out := []byte{q.QCI, b[0], b[1], b[2], b[3]}
	if needExt || needExt2 {
		out = append(out, e[:]...)
	}
	if needExt2 {
		out = append(out, e2[:]...)
	}
	return out
}

// DecodeEPSQoS decodes the EPS QoS IE value.
func DecodeEPSQoS(b []byte) EPSQoS {
	var q EPSQoS
	if len(b) == 0 {
		return q
	}
	q.QCI = b[0]
	if len(b) < 5 {
		return q
	}
	var e, e2 [4]byte
	if len(b) >= 9 {
		copy(e[:], b[5:9])
	}
	if len(b) >= 13 {
		copy(e2[:], b[9:13])
	}
	q.MBRUL = decRate(b[1], e[0], e2[0], false)
	q.MBRDL = decRate(b[2], e[1], e2[1], false)
	q.GBRUL = decRate(b[3], e[2], e2[2], false)
	q.GBRDL = decRate(b[4], e[3], e2[3], false)
	return q
}

// EncodeAPNAMBR encodes APN-AMBR (kbit/s).
func EncodeAPNAMBR(dlKbps, ulKbps uint64) []byte {
	db, de, de2 := encRate(dlKbps, true)
	ub, ue, ue2 := encRate(ulKbps, true)
	out := []byte{db, ub}
	if de != 0 || ue != 0 || de2 != 0 || ue2 != 0 {
		out = append(out, de, ue)
	}
	if de2 != 0 || ue2 != 0 {
		out = append(out, de2, ue2)
	}
	return out
}

// DecodeAPNAMBR decodes APN-AMBR into kbit/s.
func DecodeAPNAMBR(b []byte) (dl, ul uint64) {
	var x [6]byte
	copy(x[:], b)
	return decRate(x[0], x[2], x[4], true), decRate(x[1], x[3], x[5], true)
}

// EncodeAPN encodes an access point name in DNS label form.
func EncodeAPN(apn string) []byte {
	var out []byte
	for _, l := range strings.Split(apn, ".") {
		if l == "" {
			continue
		}
		out = append(out, byte(len(l)))
		out = append(out, l...)
	}
	return out
}

// DecodeAPN decodes a DNS-label access point name.
func DecodeAPN(b []byte) string {
	var parts []string
	for len(b) > 0 {
		l := int(b[0])
		if l+1 > len(b) {
			break
		}
		parts = append(parts, string(b[1:1+l]))
		b = b[1+l:]
	}
	return strings.Join(parts, ".")
}

// EncodePDNAddress encodes the PDN address IE value.
func EncodePDNAddress(pdnType uint8, v4 net.IP, iid []byte) []byte {
	out := []byte{pdnType & 0x7}
	switch pdnType {
	case PDNIPv4:
		out = append(out, ipv4(v4)...)
	case PDNIPv6:
		out = append(out, pad8(iid)...)
	case PDNIPv4v6:
		out = append(out, pad8(iid)...)
		out = append(out, ipv4(v4)...)
	}
	return out
}

func ipv4(ip net.IP) []byte {
	if v := ip.To4(); v != nil {
		return []byte(v)
	}
	return []byte{0, 0, 0, 0}
}

func pad8(b []byte) []byte {
	out := make([]byte, 8)
	copy(out, b)
	return out
}

// DecodePDNAddress decodes the PDN address IE value.
func DecodePDNAddress(b []byte) (pdnType uint8, v4 net.IP, iid []byte) {
	if len(b) == 0 {
		return 0, nil, nil
	}
	pdnType = b[0] & 7
	switch {
	case pdnType == PDNIPv4 && len(b) >= 5:
		v4 = net.IP(b[1:5])
	case pdnType == PDNIPv6 && len(b) >= 9:
		iid = b[1:9]
	case pdnType == PDNIPv4v6 && len(b) >= 13:
		iid, v4 = b[1:9], net.IP(b[9:13])
	}
	return
}

// PCO container identifiers (24.008 10.5.6.3).
const (
	PCOPCSCFv6       uint16 = 0x0001
	PCOIMCNFlag      uint16 = 0x0002
	PCODNSv6         uint16 = 0x0003
	PCOBearerControl uint16 = 0x0005
	PCOIPAllocNAS    uint16 = 0x000a
	PCOIPv4DHCP      uint16 = 0x000b
	PCOPCSCFv4       uint16 = 0x000c
	PCODNSv4         uint16 = 0x000d
	PCOMTUv4         uint16 = 0x0010
	PCOIPCP          uint16 = 0x8021
)

// PCOItem is one protocol/container entry.
type PCOItem struct {
	ID   uint16
	Data []byte
}

// PCO is a protocol configuration options value.
type PCO struct {
	Items []PCOItem
}

// ParsePCO parses a PCO / ePCO value.
func ParsePCO(b []byte) (*PCO, error) {
	if len(b) < 1 {
		return nil, ErrTruncated
	}
	p := &PCO{}
	b = b[1:]
	for len(b) >= 3 {
		id := binary.BigEndian.Uint16(b)
		l := int(b[2])
		if 3+l > len(b) {
			return p, ErrTruncated
		}
		p.Items = append(p.Items, PCOItem{ID: id, Data: append([]byte(nil), b[3:3+l]...)})
		b = b[3+l:]
	}
	return p, nil
}

// Encode serialises the PCO (configuration protocol PPP).
func (p *PCO) Encode() []byte {
	out := []byte{0x80}
	for _, it := range p.Items {
		out = append(out, byte(it.ID>>8), byte(it.ID), byte(len(it.Data)))
		out = append(out, it.Data...)
	}
	return out
}

// Has reports whether a container id is present.
func (p *PCO) Has(id uint16) bool {
	for _, it := range p.Items {
		if it.ID == id {
			return true
		}
	}
	return false
}

// Add appends a container.
func (p *PCO) Add(id uint16, data []byte) { p.Items = append(p.Items, PCOItem{ID: id, Data: data}) }

// RequestsIPCPDNS reports whether an IPCP container asks for DNS servers.
func (it PCOItem) RequestsIPCPDNS() bool {
	return it.ID == PCOIPCP && len(it.Data) >= 4 && it.Data[0] == 0x01
}

// IPCPDNSNak builds an IPCP Configure-Nak carrying primary/secondary DNS.
func IPCPDNSNak(id uint8, dns []net.IP) []byte {
	opts := []byte{}
	codes := []byte{0x81, 0x83}
	for i, ip := range dns {
		if i >= 2 {
			break
		}
		if v4 := ip.To4(); v4 != nil {
			opts = append(opts, codes[i], 6)
			opts = append(opts, v4...)
		}
	}
	l := 4 + len(opts)
	return append([]byte{0x03, id, byte(l >> 8), byte(l)}, opts...)
}

var gsm7Safe = func() [128]bool {
	var t [128]bool
	for c := 0x20; c < 0x7f; c++ {
		t[c] = true
	}
	for _, c := range []byte{'$', '@', '[', '\\', ']', '^', '_', '`', '{', '|', '}', '~'} {
		t[c] = false
	}
	return t
}()

// EncodeNetworkName encodes a network name (24.008 10.5.3.5a) using the
// GSM 7-bit default alphabet when possible, UCS2 otherwise.
func EncodeNetworkName(name string) []byte {
	gsm := true
	for i := 0; i < len(name); i++ {
		if name[i] >= 0x80 || !gsm7Safe[name[i]] {
			gsm = false
			break
		}
	}
	if gsm {
		var out []byte
		var acc uint32
		var nb uint
		for i := 0; i < len(name); i++ {
			acc |= uint32(name[i]&0x7f) << nb
			nb += 7
			for nb >= 8 {
				out = append(out, byte(acc))
				acc >>= 8
				nb -= 8
			}
		}
		spare := 0
		if nb > 0 {
			out = append(out, byte(acc))
			spare = 8 - int(nb)
		}
		return append([]byte{0x80 | byte(spare)}, out...)
	}
	out := []byte{0x90}
	for _, u := range utf16.Encode([]rune(name)) {
		out = append(out, byte(u>>8), byte(u))
	}
	return out
}

// DecodeNetworkName decodes a network name value.
func DecodeNetworkName(b []byte) string {
	if len(b) < 1 {
		return ""
	}
	cs := b[0] >> 4 & 0x7
	spare := int(b[0] & 0x7)
	t := b[1:]
	if cs == 1 {
		u := make([]uint16, len(t)/2)
		for i := range u {
			u[i] = binary.BigEndian.Uint16(t[2*i:])
		}
		return string(utf16.Decode(u))
	}
	nchars := (len(t)*8 - spare) / 7
	out := make([]byte, 0, nchars)
	for i := 0; i < nchars; i++ {
		bit := i * 7
		v := uint16(t[bit/8])
		if bit/8+1 < len(t) {
			v |= uint16(t[bit/8+1]) << 8
		}
		out = append(out, byte(v>>uint(bit%8))&0x7f)
	}
	return string(out)
}

func bcdSwap(v int) byte { return byte(v%10)<<4 | byte(v/10%10) }

// EncodeTimeZone encodes a time zone offset (24.008 10.5.3.8).
func EncodeTimeZone(offsetSeconds int) byte {
	q := offsetSeconds / 900
	neg := q < 0
	if neg {
		q = -q
	}
	b := bcdSwap(q)
	if neg {
		b |= 0x08
	}
	return b
}

// EncodeUTCAndTZ encodes "Universal time and local time zone" (7 octets).
func EncodeUTCAndTZ(t time.Time) []byte {
	u := t.UTC()
	_, off := t.Zone()
	return []byte{bcdSwap(u.Year() % 100), bcdSwap(int(u.Month())), bcdSwap(u.Day()),
		bcdSwap(u.Hour()), bcdSwap(u.Minute()), bcdSwap(u.Second()), EncodeTimeZone(off)}
}

// EmergencyNumber is one entry of the emergency number list.
type EmergencyNumber struct {
	Categories uint8  `json:"categories"`
	Number     string `json:"number"`
}

// EncodeEmergencyNumbers encodes an emergency number list (24.008 10.5.3.13).
func EncodeEmergencyNumbers(list []EmergencyNumber) []byte {
	var out []byte
	for _, e := range list {
		d := ident.EncodeTBCD(e.Number)
		out = append(out, byte(1+len(d)), e.Categories&0x1f)
		out = append(out, d...)
	}
	return out
}

// EPS network feature support flags (24.301 9.9.3.12A).
const (
	NFIMSVoPS uint8 = 0x01
	NFEMCBS   uint8 = 0x02
	NFEPCLCS  uint8 = 0x04
	NFESRPS   uint8 = 0x20
)

// EncodeBearerStatus encodes an EPS bearer context status bitmap.
func EncodeBearerStatus(ebis []uint8) []byte {
	var v uint16
	for _, e := range ebis {
		if e < 16 {
			v |= 1 << e
		}
	}
	return []byte{byte(v), byte(v >> 8)}
}

// DecodeBearerStatus decodes an EPS bearer context status bitmap.
func DecodeBearerStatus(b []byte) map[uint8]bool {
	out := map[uint8]bool{}
	if len(b) < 2 {
		return out
	}
	v := uint16(b[0]) | uint16(b[1])<<8
	for e := uint8(5); e < 16; e++ {
		out[e] = v&(1<<e) != 0
	}
	return out
}

// PagingDRXFromDRXParam maps the UE's DRX parameter (24.008 10.5.5.6) to the
// S1AP PagingDRX enumeration; ok is false when the UE did not specify one.
func PagingDRXFromDRXParam(b []byte) (v uint8, ok bool) {
	if len(b) < 2 {
		return 0, false
	}
	switch b[1] >> 4 {
	case 6:
		return 0, true
	case 7:
		return 1, true
	case 8:
		return 2, true
	case 9:
		return 3, true
	}
	return 0, false
}
