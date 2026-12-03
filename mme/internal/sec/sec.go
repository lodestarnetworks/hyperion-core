package sec

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// Algorithm identifiers (TS 33.401 5.1.3 / TS 24.301 9.9.3.23).
const (
	EEA0 uint8 = 0
	EEA1 uint8 = 1
	EEA2 uint8 = 2
	EEA3 uint8 = 3

	EIA0 uint8 = 0
	EIA1 uint8 = 1
	EIA2 uint8 = 2
	EIA3 uint8 = 3
)

// Directions.
const (
	Uplink   uint8 = 0
	Downlink uint8 = 1
)

// Algorithm type distinguishers for algorithm key derivation (TS 33.401 A.7).
const (
	NASEncAlg uint8 = 0x01
	NASIntAlg uint8 = 0x02
	RRCEncAlg uint8 = 0x03
	RRCIntAlg uint8 = 0x04
	UPEncAlg  uint8 = 0x05
	UPIntAlg  uint8 = 0x06
)

// ErrAlgorithm reports an unsupported algorithm identifier.
var ErrAlgorithm = errors.New("sec: unsupported algorithm")

// Cipher applies EEA<alg> to data (whole octets) and returns a new slice.
func Cipher(alg uint8, key []byte, count uint32, bearer, dir uint8, data []byte) ([]byte, error) {
	nbits := 8 * len(data)
	switch alg {
	case EEA0:
		return append([]byte(nil), data...), nil
	case EEA1:
		return EEA1Cipher(key, count, bearer, dir, data, nbits), nil
	case EEA2:
		return EEA2Cipher(key, count, bearer, dir, data, nbits), nil
	case EEA3:
		return EEA3Cipher(key, count, bearer, dir, data, nbits), nil
	}
	return nil, fmt.Errorf("%w: EEA%d", ErrAlgorithm, alg)
}

// MAC computes the 32-bit NAS/RRC MAC with EIA<alg>. EIA0 yields zero.
func MAC(alg uint8, key []byte, count uint32, bearer, dir uint8, data []byte) ([4]byte, error) {
	nbits := 8 * len(data)
	switch alg {
	case EIA0:
		return [4]byte{}, nil
	case EIA1:
		return EIA1MAC(key, count, bearer, dir, data, nbits), nil
	case EIA2:
		return EIA2MAC(key, count, bearer, dir, data, nbits), nil
	case EIA3:
		return EIA3MAC(key, count, bearer, dir, data, nbits), nil
	}
	return [4]byte{}, fmt.Errorf("%w: EIA%d", ErrAlgorithm, alg)
}

// EEA2Cipher is 128-EEA2 (AES-128 in CTR mode, TS 33.401 B.1.3).
func EEA2Cipher(key []byte, count uint32, bearer, dir uint8, data []byte, nbits int) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	var iv [16]byte
	binary.BigEndian.PutUint32(iv[0:4], count)
	iv[4] = (bearer&0x1f)<<3 | (dir&1)<<2
	in := data[:(nbits+7)/8]
	out := make([]byte, len(in))
	cipher.NewCTR(block, iv[:]).XORKeyStream(out, in)
	maskTail(out, nbits)
	return out
}

// EIA2MAC is 128-EIA2 (AES-128 CMAC, TS 33.401 B.2.3).
func EIA2MAC(key []byte, count uint32, bearer, dir uint8, data []byte, nbits int) [4]byte {
	m := make([]byte, 8+(nbits+7)/8)
	binary.BigEndian.PutUint32(m[0:4], count)
	m[4] = (bearer&0x1f)<<3 | (dir&1)<<2
	copy(m[8:], data[:(nbits+7)/8])
	t := CMAC(key, m, 64+nbits)
	var mac [4]byte
	copy(mac[:], t[:4])
	return mac
}

func cmacDouble(b [16]byte) [16]byte {
	var out [16]byte
	carry := b[0] >> 7
	for i := 0; i < 15; i++ {
		out[i] = b[i]<<1 | b[i+1]>>7
	}
	out[15] = b[15] << 1
	if carry != 0 {
		out[15] ^= 0x87
	}
	return out
}

// CMAC computes AES-CMAC (RFC 4493 / NIST SP 800-38B) over the first nbits
// bits of msg.
func CMAC(key, msg []byte, nbits int) [16]byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	var l [16]byte
	block.Encrypt(l[:], l[:])
	k1 := cmacDouble(l)
	k2 := cmacDouble(k1)
	n := (nbits + 127) / 128
	complete := nbits > 0 && nbits%128 == 0
	if n == 0 {
		n = 1
	}
	var x [16]byte
	for i := 0; i < n-1; i++ {
		for j := 0; j < 16; j++ {
			x[j] ^= msg[16*i+j]
		}
		block.Encrypt(x[:], x[:])
	}
	var last [16]byte
	rem := nbits - 128*(n-1)
	copy(last[:], msg[16*(n-1):min(len(msg), 16*n)])
	if complete {
		for j := range last {
			last[j] ^= k1[j]
		}
	} else {
		// keep rem bits, append a single 1 bit, zero the rest
		for i := rem; i < 128; i++ {
			last[i/8] &^= 0x80 >> uint(i%8)
		}
		last[rem/8] |= 0x80 >> uint(rem%8)
		for j := range last {
			last[j] ^= k2[j]
		}
	}
	for j := range x {
		x[j] ^= last[j]
	}
	block.Encrypt(x[:], x[:])
	return x
}

// KDF is the generic 3GPP key derivation function (TS 33.220 B.2):
// HMAC-SHA-256(key, FC || P0 || L0 || P1 || L1 ...).
func KDF(key []byte, fc byte, params ...[]byte) []byte {
	s := []byte{fc}
	for _, p := range params {
		s = append(s, p...)
		s = append(s, byte(len(p)>>8), byte(len(p)))
	}
	h := hmac.New(sha256.New, key)
	h.Write(s)
	return h.Sum(nil)
}

// KASME derives K_ASME from CK||IK (TS 33.401 A.2). sn is the 3-octet
// serving network identity (PLMN id) and sqnXorAK the 6-octet SQN xor AK.
func KASME(ck, ik, sn, sqnXorAK []byte) []byte {
	k := append(append([]byte(nil), ck...), ik...)
	return KDF(k, 0x10, sn, sqnXorAK)
}

// KeNB derives K_eNB from K_ASME and an uplink NAS COUNT (TS 33.401 A.3).
func KeNB(kasme []byte, ulCount uint32) []byte {
	var c [4]byte
	binary.BigEndian.PutUint32(c[:], ulCount)
	return KDF(kasme, 0x11, c[:])
}

// NH derives the next hop key from K_ASME and the sync input (the initial
// K_eNB or the previous NH), TS 33.401 A.4.
func NH(kasme, sync []byte) []byte { return KDF(kasme, 0x12, sync) }

// AlgKey derives a 128-bit algorithm key (TS 33.401 A.7).
func AlgKey(k []byte, distinguisher, algID uint8) []byte {
	out := KDF(k, 0x15, []byte{distinguisher}, []byte{algID})
	return out[16:32]
}

// MapToUMTS derives CK' and IK' from K_ASME for a move to GERAN or UTRAN
// (TS 33.401 A.13, FC 0x1B, with the uplink NAS COUNT for idle mode
// mobility or the downlink one for handover).
func MapToUMTS(kasme []byte, count uint32) (ck, ik []byte) {
	k := KDF(kasme, 0x1b, []byte{byte(count >> 24), byte(count >> 16), byte(count >> 8), byte(count)})
	return k[:16], k[16:32]
}

// NASToken is the 16-bit token a UE presents for idle mode mobility to
// GERAN or UTRAN (TS 33.401 A.9, FC 0x17): the least significant bits of
// the KDF output over the uplink NAS COUNT.
func NASToken(kasme []byte, ulCount uint32) uint16 {
	k := KDF(kasme, 0x17, []byte{byte(ulCount >> 24), byte(ulCount >> 16), byte(ulCount >> 8), byte(ulCount)})
	return uint16(k[len(k)-2])<<8 | uint16(k[len(k)-1])
}
