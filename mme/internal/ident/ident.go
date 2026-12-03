// Package ident holds the 3GPP identity types shared by every interface of
// the MME (TS 23.003): PLMN, TAI, ECGI, GUMMEI, GUTI and TBCD digit strings.
package ident

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// PLMN is a TBCD-encoded PLMN identity as carried on S1AP, NAS, GTPv2 and
// Diameter (TS 24.008 10.5.1.13).
type PLMN [3]byte

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// NewPLMN builds a PLMN from decimal MCC (3 digits) and MNC (2 or 3 digits).
func NewPLMN(mcc, mnc string) (PLMN, error) {
	var p PLMN
	if len(mcc) != 3 || (len(mnc) != 2 && len(mnc) != 3) || !allDigits(mcc+mnc) {
		return p, fmt.Errorf("invalid PLMN %q/%q", mcc, mnc)
	}
	p[0] = (mcc[1]-'0')<<4 | (mcc[0] - '0')
	m3 := byte(0xf)
	if len(mnc) == 3 {
		m3 = mnc[2] - '0'
	}
	p[1] = m3<<4 | (mcc[2] - '0')
	p[2] = (mnc[1]-'0')<<4 | (mnc[0] - '0')
	return p, nil
}

// MustPLMN is NewPLMN for constants; it panics on error.
func MustPLMN(mcc, mnc string) PLMN {
	p, err := NewPLMN(mcc, mnc)
	if err != nil {
		panic(err)
	}
	return p
}

func nib(b byte) byte {
	if b <= 9 {
		return '0' + b
	}
	return "abcdef"[b-10]
}

// MCC returns the decimal mobile country code.
func (p PLMN) MCC() string { return string([]byte{nib(p[0] & 0xf), nib(p[0] >> 4), nib(p[1] & 0xf)}) }

// MNC returns the decimal mobile network code (2 or 3 digits).
func (p PLMN) MNC() string {
	s := []byte{nib(p[2] & 0xf), nib(p[2] >> 4)}
	if p[1]>>4 != 0xf {
		s = append(s, nib(p[1]>>4))
	}
	return string(s)
}

// String formats the PLMN as "MCC-MNC".
func (p PLMN) String() string { return p.MCC() + "-" + p.MNC() }

// Prefix is the IMSI prefix (MCC+MNC) of the PLMN.
func (p PLMN) Prefix() string { return p.MCC() + p.MNC() }

// Realm returns the EPC home network realm (TS 23.003 19.2).
func (p PLMN) Realm() string {
	mnc := p.MNC()
	if len(mnc) == 2 {
		mnc = "0" + mnc
	}
	return fmt.Sprintf("epc.mnc%s.mcc%s.3gppnetwork.org", mnc, p.MCC())
}

// ParsePLMN parses "MCC-MNC", "MCCMNC" (5/6 digits) or "MCC/MNC".
func ParsePLMN(s string) (PLMN, error) {
	s = strings.TrimSpace(s)
	for _, sep := range []string{"-", "/", ":"} {
		if i := strings.Index(s, sep); i > 0 {
			return NewPLMN(s[:i], s[i+1:])
		}
	}
	if len(s) == 5 || len(s) == 6 {
		return NewPLMN(s[:3], s[3:])
	}
	return PLMN{}, fmt.Errorf("invalid PLMN %q", s)
}

// MarshalText implements encoding.TextMarshaler ("MCC-MNC").
func (p PLMN) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (p *PLMN) UnmarshalText(b []byte) error {
	v, err := ParsePLMN(string(b))
	if err != nil {
		return err
	}
	*p = v
	return nil
}

// TAI is a tracking area identity.
type TAI struct {
	PLMN PLMN   `json:"plmn"`
	TAC  uint16 `json:"tac"`
}

func (t TAI) String() string { return fmt.Sprintf("%s/%d", t.PLMN, t.TAC) }

// ECGI is an E-UTRAN cell global identity (28-bit cell identity).
type ECGI struct {
	PLMN PLMN   `json:"plmn"`
	ECI  uint32 `json:"eci"`
}

func (e ECGI) String() string { return fmt.Sprintf("%s/%07x", e.PLMN, e.ECI) }

// ENBID returns the macro eNB part (20 most significant bits) of the cell id.
func (e ECGI) ENBID() uint32 { return e.ECI >> 8 }

// GUMMEI is a globally unique MME identifier.
type GUMMEI struct {
	PLMN  PLMN   `json:"plmn"`
	MMEGI uint16 `json:"mmegi"`
	MMEC  uint8  `json:"mmec"`
}

func (g GUMMEI) String() string { return fmt.Sprintf("%s/%04x/%02x", g.PLMN, g.MMEGI, g.MMEC) }

// GUTI is a globally unique temporary identity.
type GUTI struct {
	GUMMEI
	MTMSI uint32 `json:"mtmsi"`
}

func (g GUTI) String() string { return fmt.Sprintf("%s/%08x", g.GUMMEI, g.MTMSI) }

// EncodeTBCD packs decimal digits as TBCD with an 0xF filler for odd lengths.
func EncodeTBCD(d string) []byte {
	out := make([]byte, (len(d)+1)/2)
	for i := 0; i < len(d); i++ {
		v := d[i] - '0'
		if d[i] == '*' {
			v = 0xa
		} else if d[i] == '#' {
			v = 0xb
		}
		if i%2 == 0 {
			out[i/2] = 0xf0 | v
		} else {
			out[i/2] = out[i/2]&0x0f | v<<4
		}
	}
	return out
}

// DecodeTBCD unpacks TBCD digits, stopping at the first 0xF filler.
func DecodeTBCD(b []byte) string {
	var sb strings.Builder
	for _, x := range b {
		for _, n := range []byte{x & 0xf, x >> 4} {
			switch {
			case n == 0xf:
				return sb.String()
			case n <= 9:
				sb.WriteByte('0' + n)
			case n == 0xa:
				sb.WriteByte('*')
			case n == 0xb:
				sb.WriteByte('#')
			default:
				sb.WriteByte('?')
			}
		}
	}
	return sb.String()
}

// ValidIMSI checks the IMSI is 6..15 digits.
func ValidIMSI(s string) bool { return len(s) >= 6 && len(s) <= 15 && allDigits(s) }

// ErrBadAddress reports an invalid transport address.
var ErrBadAddress = errors.New("invalid transport address")

// IPBytes returns the 4- or 16-octet form of ip.
func IPBytes(ip net.IP) []byte {
	if v4 := ip.To4(); v4 != nil {
		return []byte(v4)
	}
	return []byte(ip.To16())
}

// IPFromBytes converts a 4, 16 or 20 (v4+v6) octet address to an IP,
// preferring IPv4.
func IPFromBytes(b []byte) net.IP {
	switch len(b) {
	case 4:
		return net.IPv4(b[0], b[1], b[2], b[3]).To4()
	case 16:
		return net.IP(append([]byte(nil), b...))
	case 20:
		return net.IPv4(b[0], b[1], b[2], b[3]).To4()
	}
	return nil
}
