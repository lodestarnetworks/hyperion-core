package sec

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"errors"
)

// Milenage implements the 3GPP authentication and key generation functions
// f1, f1*, f2, f3, f4, f5 and f5* (TS 35.206).
type Milenage struct {
	block cipher.Block
	opc   [16]byte
}

// OPc computes OPc = OP xor E_K(OP).
func OPc(k, op []byte) ([16]byte, error) {
	var out [16]byte
	b, err := aes.NewCipher(k)
	if err != nil {
		return out, err
	}
	b.Encrypt(out[:], op)
	for i := range out {
		out[i] ^= op[i]
	}
	return out, nil
}

// NewMilenage builds a MILENAGE instance from K and OPc.
func NewMilenage(k, opc []byte) (*Milenage, error) {
	if len(k) != 16 || len(opc) != 16 {
		return nil, errors.New("milenage: K and OPc must be 16 octets")
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	m := &Milenage{block: b}
	copy(m.opc[:], opc)
	return m, nil
}

func xor16(a, b []byte) [16]byte {
	var o [16]byte
	for i := 0; i < 16; i++ {
		o[i] = a[i] ^ b[i]
	}
	return o
}

func rot16(x [16]byte, bytes int) [16]byte {
	var o [16]byte
	for i := 0; i < 16; i++ {
		o[i] = x[(i+bytes)%16]
	}
	return o
}

func (m *Milenage) temp(rand []byte) [16]byte {
	in := xor16(rand, m.opc[:])
	var t [16]byte
	m.block.Encrypt(t[:], in[:])
	return t
}

func (m *Milenage) out(temp [16]byte, rotBytes int, c byte) [16]byte {
	x := xor16(temp[:], m.opc[:])
	x = rot16(x, rotBytes)
	x[15] ^= c
	var o [16]byte
	m.block.Encrypt(o[:], x[:])
	return xor16(o[:], m.opc[:])
}

// F1 returns MAC-A (f1) and MAC-S (f1*).
func (m *Milenage) F1(rand, sqn, amf []byte) (macA, macS [8]byte) {
	temp := m.temp(rand)
	var in1 [16]byte
	copy(in1[0:6], sqn)
	copy(in1[6:8], amf)
	copy(in1[8:14], sqn)
	copy(in1[14:16], amf)
	x := xor16(in1[:], m.opc[:])
	x = rot16(x, 8) // r1 = 64
	for i := range x {
		x[i] ^= temp[i]
	}
	var o [16]byte
	m.block.Encrypt(o[:], x[:])
	o = xor16(o[:], m.opc[:])
	copy(macA[:], o[0:8])
	copy(macS[:], o[8:16])
	return
}

// F2345 returns RES (f2), CK (f3), IK (f4) and AK (f5).
func (m *Milenage) F2345(rand []byte) (res [8]byte, ck, ik [16]byte, ak [6]byte) {
	temp := m.temp(rand)
	o2 := m.out(temp, 0, 1)
	copy(ak[:], o2[0:6])
	copy(res[:], o2[8:16])
	ck = m.out(temp, 4, 2)
	ik = m.out(temp, 8, 4)
	return
}

// F5Star returns AK* used for re-synchronisation.
func (m *Milenage) F5Star(rand []byte) (akStar [6]byte) {
	o5 := m.out(m.temp(rand), 12, 8)
	copy(akStar[:], o5[0:6])
	return
}

// Vector is an EPS authentication vector.
type Vector struct {
	RAND  [16]byte
	XRES  []byte
	AUTN  [16]byte
	KASME []byte
	CK    [16]byte
	IK    [16]byte
	AK    [6]byte
}

// GenerateVector builds an EPS AV for serving network sn (3-octet PLMN id).
func (m *Milenage) GenerateVector(rand, sqn, amf, sn []byte) Vector {
	var v Vector
	copy(v.RAND[:], rand)
	macA, _ := m.F1(rand, sqn, amf)
	res, ck, ik, ak := m.F2345(rand)
	v.XRES = res[:]
	v.CK, v.IK, v.AK = ck, ik, ak
	var sqnAK [6]byte
	for i := 0; i < 6; i++ {
		sqnAK[i] = sqn[i] ^ ak[i]
	}
	copy(v.AUTN[0:6], sqnAK[:])
	copy(v.AUTN[6:8], amf)
	copy(v.AUTN[8:16], macA[:])
	v.KASME = KASME(ck[:], ik[:], sn, sqnAK[:])
	return v
}

// Resync verifies AUTS for rand and returns SQN_MS (TS 33.102 6.3.5).
func (m *Milenage) Resync(rand, auts []byte) ([6]byte, error) {
	var sqn [6]byte
	if len(auts) != 14 {
		return sqn, errors.New("milenage: AUTS must be 14 octets")
	}
	akS := m.F5Star(rand)
	for i := 0; i < 6; i++ {
		sqn[i] = auts[i] ^ akS[i]
	}
	_, macS := m.F1(rand, sqn[:], []byte{0, 0})
	if subtle.ConstantTimeCompare(macS[:], auts[6:14]) != 1 {
		return sqn, errors.New("milenage: AUTS MAC-S mismatch")
	}
	return sqn, nil
}

// UEAuthenticate is the USIM side of EPS AKA: it verifies AUTN and returns
// RES, CK and IK. If the sequence number is not acceptable to the caller
// (checkSQN returns false) it returns ErrSyncFailure together with AUTS.
func (m *Milenage) UEAuthenticate(rand, autn []byte, checkSQN func(sqn [6]byte) bool, sqnMS [6]byte) (res []byte, ck, ik [16]byte, auts []byte, err error) {
	r, c, i, ak := m.F2345(rand)
	var sqn [6]byte
	for j := 0; j < 6; j++ {
		sqn[j] = autn[j] ^ ak[j]
	}
	macA, _ := m.F1(rand, sqn[:], autn[6:8])
	if subtle.ConstantTimeCompare(macA[:], autn[8:16]) != 1 {
		return nil, ck, ik, nil, ErrMACFailure
	}
	if checkSQN != nil && !checkSQN(sqn) {
		akS := m.F5Star(rand)
		_, macS := m.F1(rand, sqnMS[:], []byte{0, 0})
		a := make([]byte, 14)
		for j := 0; j < 6; j++ {
			a[j] = sqnMS[j] ^ akS[j]
		}
		copy(a[6:], macS[:])
		return nil, ck, ik, a, ErrSyncFailure
	}
	return r[:], c, i, nil, nil
}

// USIM verification errors.
var (
	ErrMACFailure  = errors.New("milenage: AUTN MAC failure")
	ErrSyncFailure = errors.New("milenage: SQN out of range")
)
