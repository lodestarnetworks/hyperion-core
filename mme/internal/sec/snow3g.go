// Package sec implements the 3GPP security functions an MME needs:
// the EPS NAS ciphering and integrity algorithms (128-EEA1/2/3,
// 128-EIA1/2/3 per TS 33.401 Annex B), the key derivation function
// (TS 33.220 Annex B / TS 33.401 Annex A) and MILENAGE (TS 35.206) for the
// lab HSS and the UE simulator.
package sec

import "encoding/binary"

// SNOW 3G (ETSI/SAGE "Specification of the 3GPP Confidentiality and
// Integrity Algorithms UEA2 & UIA2", Document 2).

var (
	snowSR   [256]byte // Rijndael S-box
	snowSQ   [256]byte // Dickson-polynomial S-box
	mulAlpha [256]uint32
	divAlpha [256]uint32
)

func gf8Mul(a, b byte, poly byte) byte {
	var p byte
	for b != 0 {
		if b&1 != 0 {
			p ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= poly
		}
		b >>= 1
	}
	return p
}

func gf8Pow(a byte, e int, poly byte) byte {
	r := byte(1)
	for e > 0 {
		if e&1 != 0 {
			r = gf8Mul(r, a, poly)
		}
		a = gf8Mul(a, a, poly)
		e >>= 1
	}
	return r
}

func rotl8(b byte, n uint) byte { return b<<n | b>>(8-n) }

func init() {
	// AES S-box: multiplicative inverse in GF(2^8)/0x11B followed by the
	// Rijndael affine transform.
	for i := 0; i < 256; i++ {
		x := byte(i)
		inv := byte(0)
		if x != 0 {
			inv = gf8Pow(x, 254, 0x1b)
		}
		snowSR[i] = inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^ rotl8(inv, 4) ^ 0x63
	}
	// SQ(x) = g49(x) XOR 0x25 over GF(2^8) defined by x^8+x^6+x^5+x^3+1.
	for i := 0; i < 256; i++ {
		x := byte(i)
		var g byte
		for _, e := range []int{1, 9, 13, 15, 33, 41, 45, 47, 49} {
			g ^= gf8Pow(x, e, 0x69)
		}
		snowSQ[i] = g ^ 0x25
	}
	for c := 0; c < 256; c++ {
		b := byte(c)
		mulAlpha[c] = uint32(mulxPow(b, 23, 0xa9))<<24 | uint32(mulxPow(b, 245, 0xa9))<<16 |
			uint32(mulxPow(b, 48, 0xa9))<<8 | uint32(mulxPow(b, 239, 0xa9))
		divAlpha[c] = uint32(mulxPow(b, 16, 0xa9))<<24 | uint32(mulxPow(b, 39, 0xa9))<<16 |
			uint32(mulxPow(b, 6, 0xa9))<<8 | uint32(mulxPow(b, 64, 0xa9))
	}
}

func mulx(v, c byte) byte {
	if v&0x80 != 0 {
		return v<<1 ^ c
	}
	return v << 1
}

func mulxPow(v byte, i int, c byte) byte {
	for ; i > 0; i-- {
		v = mulx(v, c)
	}
	return v
}

func snowS(w uint32, box *[256]byte, c byte) uint32 {
	w0, w1, w2, w3 := box[w>>24], box[w>>16&0xff], box[w>>8&0xff], box[w&0xff]
	r0 := mulx(w0, c) ^ w1 ^ w2 ^ mulx(w3, c) ^ w3
	r1 := mulx(w0, c) ^ w0 ^ mulx(w1, c) ^ w2 ^ w3
	r2 := w0 ^ mulx(w1, c) ^ w1 ^ mulx(w2, c) ^ w3
	r3 := w0 ^ w1 ^ mulx(w2, c) ^ w2 ^ mulx(w3, c)
	return uint32(r0)<<24 | uint32(r1)<<16 | uint32(r2)<<8 | uint32(r3)
}

type snow3g struct {
	s          [16]uint32
	r1, r2, r3 uint32
}

func (g *snow3g) clockFSM() uint32 {
	f := (g.s[15] + g.r1) ^ g.r2
	r := g.r2 + (g.r3 ^ g.s[5])
	g.r3 = snowS(g.r2, &snowSQ, 0x69)
	g.r2 = snowS(g.r1, &snowSR, 0x1b)
	g.r1 = r
	return f
}

func (g *snow3g) clockLFSR(f uint32, initMode bool) {
	v := g.s[0]<<8 ^ mulAlpha[g.s[0]>>24] ^ g.s[2] ^ g.s[11]>>8 ^ divAlpha[g.s[11]&0xff]
	if initMode {
		v ^= f
	}
	copy(g.s[0:15], g.s[1:16])
	g.s[15] = v
}

// newSnow3G initialises SNOW 3G with key words k0..k3 and IV words IV0..IV3
// using the specification's indexing (k[3] is the first 32 bits of the key).
func newSnow3G(k, iv [4]uint32) *snow3g {
	g := &snow3g{}
	const one = 0xffffffff
	g.s[15] = k[3] ^ iv[0]
	g.s[14] = k[2]
	g.s[13] = k[1]
	g.s[12] = k[0] ^ iv[1]
	g.s[11] = k[3] ^ one
	g.s[10] = k[2] ^ one ^ iv[2]
	g.s[9] = k[1] ^ one ^ iv[3]
	g.s[8] = k[0] ^ one
	g.s[7], g.s[6], g.s[5], g.s[4] = k[3], k[2], k[1], k[0]
	g.s[3] = k[3] ^ one
	g.s[2] = k[2] ^ one
	g.s[1] = k[1] ^ one
	g.s[0] = k[0] ^ one
	for i := 0; i < 32; i++ {
		g.clockLFSR(g.clockFSM(), true)
	}
	g.clockFSM()
	g.clockLFSR(0, false)
	return g
}

func (g *snow3g) next() uint32 {
	z := g.clockFSM() ^ g.s[0]
	g.clockLFSR(0, false)
	return z
}

func snowKey(key []byte) [4]uint32 {
	return [4]uint32{
		binary.BigEndian.Uint32(key[12:16]),
		binary.BigEndian.Uint32(key[8:12]),
		binary.BigEndian.Uint32(key[4:8]),
		binary.BigEndian.Uint32(key[0:4]),
	}
}

// EEA1Cipher is 128-EEA1 (UEA2/f8 with the TS 33.401 B.1.2 parameter mapping).
// It ciphers nbits bits of data and returns a new slice.
func EEA1Cipher(key []byte, count uint32, bearer, dir uint8, data []byte, nbits int) []byte {
	b := uint32(bearer&0x1f)<<27 | uint32(dir&1)<<26
	g := newSnow3G(snowKey(key), [4]uint32{b, count, b, count})
	out := append([]byte(nil), data[:(nbits+7)/8]...)
	for i := 0; i < len(out); i += 4 {
		var ks [4]byte
		binary.BigEndian.PutUint32(ks[:], g.next())
		for j := 0; j < 4 && i+j < len(out); j++ {
			out[i+j] ^= ks[j]
		}
	}
	maskTail(out, nbits)
	return out
}

func mul64x(v, c uint64) uint64 {
	if v&(1<<63) != 0 {
		return v<<1 ^ c
	}
	return v << 1
}

func mul64(v, p, c uint64) uint64 {
	var r uint64
	for i := 0; i < 64; i++ {
		if p>>uint(i)&1 == 1 {
			r ^= v
		}
		v = mul64x(v, c)
	}
	return r
}

// EIA1MAC is 128-EIA1 (UIA2/f9 with FRESH = BEARER||0^27, TS 33.401 B.2.2).
func EIA1MAC(key []byte, count uint32, bearer, dir uint8, data []byte, nbits int) [4]byte {
	fresh := uint32(bearer&0x1f) << 27
	d := uint32(dir & 1)
	g := newSnow3G(snowKey(key), [4]uint32{fresh ^ d<<15, count ^ d<<31, fresh, count})
	z1, z2, z3, z4, z5 := g.next(), g.next(), g.next(), g.next(), g.next()
	p := uint64(z1)<<32 | uint64(z2)
	q := uint64(z3)<<32 | uint64(z4)
	blocks := (nbits + 63) / 64
	var eval uint64
	for i := 0; i < blocks; i++ {
		eval = mul64(eval^bitBlock64(data, nbits, i), p, 0x1b)
	}
	eval ^= uint64(nbits)
	eval = mul64(eval, q, 0x1b)
	var mac [4]byte
	binary.BigEndian.PutUint32(mac[:], uint32(eval>>32)^z5)
	return mac
}

// bitBlock64 returns the i-th 64-bit block of a bit string of nbits bits,
// zero padded.
func bitBlock64(data []byte, nbits, i int) uint64 {
	var v uint64
	for j := 0; j < 8; j++ {
		v <<= 8
		if idx := 8*i + j; idx < len(data) {
			v |= uint64(data[idx])
		}
	}
	if end := 64 * (i + 1); end > nbits {
		v &= ^uint64(0) << uint(end-nbits)
	}
	return v
}

func maskTail(b []byte, nbits int) {
	if r := nbits % 8; r != 0 && len(b) > 0 {
		b[len(b)-1] &= byte(0xff << uint(8-r))
	}
}
