package nas

import (
	"crypto/subtle"
	"errors"

	"lodestarnetworks.co.uk/mme/internal/sec"
)

// ErrMAC reports a failed NAS integrity check.
var ErrMAC = errors.New("nas: integrity check failed")

// SecurityContext is an EPS NAS security context (TS 33.401 7.2.5). The
// same type is used by the MME (sending downlink, receiving uplink) and by
// the UE simulator (the reverse).
type SecurityContext struct {
	KSI     uint8  `json:"ksi"`
	KASME   []byte `json:"-"`
	IntAlg  uint8  `json:"eia"`
	EncAlg  uint8  `json:"eea"`
	KNASInt []byte `json:"-"`
	KNASEnc []byte `json:"-"`
	ULCount uint32 `json:"ul_count"`
	DLCount uint32 `json:"dl_count"`
	Active  bool   `json:"active"`
}

// DeriveKeys derives K_NASint and K_NASenc from K_ASME for the selected
// algorithms and resets both NAS COUNTs (a new context).
func (c *SecurityContext) DeriveKeys() {
	c.KNASInt = sec.AlgKey(c.KASME, sec.NASIntAlg, c.IntAlg)
	c.KNASEnc = sec.AlgKey(c.KASME, sec.NASEncAlg, c.EncAlg)
	c.ULCount, c.DLCount = 0, 0
}

func (c *SecurityContext) counter(dir uint8) *uint32 {
	if dir == sec.Uplink {
		return &c.ULCount
	}
	return &c.DLCount
}

// Seal security-protects a plain NAS message for transmission in direction
// dir with the given security header type, then advances that NAS COUNT.
func (c *SecurityContext) Seal(plain []byte, sht uint8, dir uint8) ([]byte, error) {
	cnt := c.counter(dir)
	count := *cnt & 0xffffff
	body := plain
	if sht == SHTIntegrityCiphered || sht == SHTIntegrityCipheredNew {
		var err error
		if body, err = sec.Cipher(c.EncAlg, c.KNASEnc, count, 0, dir, plain); err != nil {
			return nil, err
		}
	}
	msg := make([]byte, 0, len(body)+1)
	msg = append(msg, byte(count))
	msg = append(msg, body...)
	mac, err := sec.MAC(c.IntAlg, c.KNASInt, count, 0, dir, msg)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 5+len(msg))
	out = append(out, sht<<4|PDEMM)
	out = append(out, mac[:]...)
	out = append(out, msg...)
	*cnt = (count + 1) & 0xffffff
	return out, nil
}

// EstimateCount reconstructs a full NAS COUNT from the 8-bit sequence
// number and the next expected count.
func EstimateCount(expected uint32, seq uint8) uint32 {
	est := expected&^0xff | uint32(seq)
	if est < expected {
		est += 0x100
	}
	return est & 0xffffff
}

// Open verifies and deciphers a security-protected NAS message received in
// direction dir. On success the receive COUNT advances past the message.
func (c *SecurityContext) Open(pdu []byte, dir uint8) (plain []byte, sht uint8, count uint32, err error) {
	if len(pdu) < 7 {
		return nil, 0, 0, ErrTruncated
	}
	sht = pdu[0] >> 4
	cnt := c.counter(dir)
	count = EstimateCount(*cnt, pdu[5])
	calc, err := sec.MAC(c.IntAlg, c.KNASInt, count, 0, dir, pdu[5:])
	if err != nil {
		return nil, sht, count, err
	}
	if c.IntAlg != sec.EIA0 && subtle.ConstantTimeCompare(calc[:], pdu[1:5]) != 1 {
		return nil, sht, count, ErrMAC
	}
	plain = pdu[6:]
	if sht == SHTIntegrityCiphered || sht == SHTIntegrityCipheredNew {
		if plain, err = sec.Cipher(c.EncAlg, c.KNASEnc, count, 0, dir, plain); err != nil {
			return nil, sht, count, err
		}
	}
	*cnt = (count + 1) & 0xffffff
	return plain, sht, count, nil
}

// SecurityHeaderType returns the security header type of an EMM PDU
// (0 for ESM or plain messages).
func SecurityHeaderType(pdu []byte) uint8 {
	if len(pdu) == 0 || pdu[0]&0x0f != PDEMM {
		return 0
	}
	return pdu[0] >> 4
}

// UnverifiedPlain returns the message inside an integrity-protected but
// unciphered PDU without checking the MAC (TS 24.301 4.4.4.3 lets the MME
// process an initial NAS message whose integrity cannot be checked).
func UnverifiedPlain(pdu []byte) []byte {
	if len(pdu) < 7 {
		return nil
	}
	switch pdu[0] >> 4 {
	case SHTIntegrity, SHTIntegrityNew:
		return pdu[6:]
	}
	return nil
}

// BuildServiceRequest builds a short-format SERVICE REQUEST (UE side) and
// advances the uplink count.
func (c *SecurityContext) BuildServiceRequest() ([]byte, error) {
	count := c.ULCount & 0xffffff
	b := []byte{SHTServiceRequest<<4 | PDEMM, (c.KSI&7)<<5 | byte(count&0x1f)}
	mac, err := sec.MAC(c.IntAlg, c.KNASInt, count, 0, sec.Uplink, b)
	if err != nil {
		return nil, err
	}
	b = append(b, mac[2], mac[3])
	c.ULCount = (count + 1) & 0xffffff
	return b, nil
}

// VerifyServiceRequest checks the short MAC of a SERVICE REQUEST (MME
// side). On success the uplink count advances and the count used is returned.
func (c *SecurityContext) VerifyServiceRequest(pdu []byte) (uint32, error) {
	if len(pdu) < 4 {
		return 0, ErrTruncated
	}
	if pdu[1]>>5 != c.KSI&7 {
		return 0, errors.New("nas: KSI mismatch in SERVICE REQUEST")
	}
	seq := uint32(pdu[1] & 0x1f)
	est := c.ULCount&^0x1f | seq
	if est < c.ULCount {
		est += 0x20
	}
	est &= 0xffffff
	mac, err := sec.MAC(c.IntAlg, c.KNASInt, est, 0, sec.Uplink, pdu[:2])
	if err != nil {
		return 0, err
	}
	if c.IntAlg != sec.EIA0 && (mac[2] != pdu[2] || mac[3] != pdu[3]) {
		return est, ErrMAC
	}
	c.ULCount = (est + 1) & 0xffffff
	return est, nil
}
