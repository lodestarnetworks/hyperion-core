// Package aper implements the ASN.1 Aligned Packed Encoding Rules
// (ITU-T X.691, ALIGNED variant) primitives used by S1AP (3GPP TS 36.413).
//
// The package is deliberately small and explicit: S1AP messages are built
// from a handful of PER building blocks (constrained whole numbers, length
// determinants, enumerations, choices, bit/octet strings and open types),
// and every IE codec in package s1ap is written directly against them.
package aper

import (
	"errors"
	"fmt"
)

// ErrShort is returned when a decoder runs past the end of its input.
var ErrShort = errors.New("aper: input too short")

// Writer accumulates an APER bit stream.
type Writer struct {
	buf   []byte
	nbits int
}

// Finish returns the encoding padded to a whole number of octets. An empty
// encoding is returned as a single zero octet (X.691 10.1.3), which is what
// an open type requires.
func (w *Writer) Finish() []byte {
	if len(w.buf) == 0 {
		return []byte{0}
	}
	return w.buf
}

// BitLen reports the number of bits written so far.
func (w *Writer) BitLen() int { return w.nbits }

// PutBit appends one bit.
func (w *Writer) PutBit(b bool) {
	if w.nbits%8 == 0 {
		w.buf = append(w.buf, 0)
	}
	if b {
		w.buf[len(w.buf)-1] |= 0x80 >> uint(w.nbits%8)
	}
	w.nbits++
}

// PutBits appends the n least significant bits of v, most significant first.
func (w *Writer) PutBits(v uint64, n int) {
	for i := n - 1; i >= 0; i-- {
		w.PutBit((v>>uint(i))&1 == 1)
	}
}

// Align pads with zero bits to the next octet boundary.
func (w *Writer) Align() {
	if r := w.nbits % 8; r != 0 {
		w.nbits += 8 - r
	}
}

// PutAligned aligns and appends whole octets.
func (w *Writer) PutAligned(b []byte) {
	w.Align()
	w.buf = append(w.buf, b...)
	w.nbits += 8 * len(b)
}

// PutRawBits appends the first nbits bits of b (MSB first) without alignment.
func (w *Writer) PutRawBits(b []byte, nbits int) {
	if nbits%8 == 0 && w.nbits%8 == 0 {
		w.buf = append(w.buf, b[:nbits/8]...)
		w.nbits += nbits
		return
	}
	for i := 0; i < nbits; i++ {
		w.PutBit(b[i/8]&(0x80>>uint(i%8)) != 0)
	}
}

func bitsFor(maxValue uint64) int {
	n := 0
	for maxValue > 0 {
		n++
		maxValue >>= 1
	}
	return n
}

func octetsFor(v uint64) int {
	n := 1
	for v > 0xff {
		n++
		v >>= 8
	}
	return n
}

// PutConstrained encodes a constrained whole number lb <= v <= ub
// (X.691 10.5.7, ALIGNED variant).
func (w *Writer) PutConstrained(v, lb, ub int64) {
	if v < lb || v > ub {
		panic(fmt.Sprintf("aper: value %d outside %d..%d", v, lb, ub))
	}
	span := uint64(ub - lb) // range - 1
	val := uint64(v - lb)
	switch {
	case span == 0:
	case span < 255: // range <= 255: bit-field
		w.PutBits(val, bitsFor(span))
	case span == 255: // range == 256: one octet, aligned
		w.Align()
		w.PutBits(val, 8)
	case span < 65536: // range <= 64K: two octets, aligned
		w.Align()
		w.PutBits(val, 16)
	default: // indefinite length case
		n := octetsFor(val)
		maxn := octetsFor(span)
		w.PutBits(uint64(n-1), bitsFor(uint64(maxn-1)))
		w.Align()
		w.PutBits(val, 8*n)
	}
}

// PutLength writes an unconstrained length determinant (< 16384).
func (w *Writer) PutLength(n int) {
	w.Align()
	switch {
	case n < 128:
		w.PutBits(uint64(n), 8)
	case n < 16384:
		w.PutBits(uint64(n)|0x8000, 16)
	default:
		panic("aper: PutLength needs fragmentation; use PutUnconstrainedOctets")
	}
}

// PutUnconstrainedOctets writes a length-prefixed octet sequence with
// fragmentation for >= 16K octets (X.691 10.9.3.8).
func (w *Writer) PutUnconstrainedOctets(b []byte) {
	for len(b) >= 16384 {
		m := len(b) / 16384
		if m > 4 {
			m = 4
		}
		w.Align()
		w.PutBits(uint64(0xC0|m), 8)
		w.PutAligned(b[:m*16384])
		b = b[m*16384:]
	}
	w.PutLength(len(b))
	w.PutAligned(b)
}

// PutOpenType writes a complete encoding as an open type.
func (w *Writer) PutOpenType(enc []byte) {
	if len(enc) == 0 {
		enc = []byte{0}
	}
	w.PutUnconstrainedOctets(enc)
}

// PutNormallySmall writes a normally small non-negative whole number (10.6).
func (w *Writer) PutNormallySmall(n uint64) {
	if n <= 63 {
		w.PutBit(false)
		w.PutBits(n, 6)
		return
	}
	w.PutBit(true)
	c := octetsFor(n)
	w.PutLength(c)
	w.Align()
	w.PutBits(n, 8*c)
}

// PutEnumerated writes an enumeration index. Values >= root are extension
// values (only valid when ext is true).
func (w *Writer) PutEnumerated(v, root int, ext bool) {
	if ext {
		if v >= root {
			w.PutBit(true)
			w.PutNormallySmall(uint64(v - root))
			return
		}
		w.PutBit(false)
	}
	w.PutConstrained(int64(v), 0, int64(root-1))
}

// PutChoice writes a CHOICE index. For an extension alternative the caller
// must then write the value with PutOpenType.
func (w *Writer) PutChoice(idx, root int, ext bool) {
	if ext {
		if idx >= root {
			w.PutBit(true)
			w.PutNormallySmall(uint64(idx - root))
			return
		}
		w.PutBit(false)
	}
	w.PutConstrained(int64(idx), 0, int64(root-1))
}

// PutSize writes the length determinant of a SIZE(lb..ub[, ...]) constraint.
// ub < 0 means unconstrained. It reports whether the length was written as
// an extension (unconstrained) length.
func (w *Writer) PutSize(n, lb, ub int, ext bool) bool {
	outside := ub >= 0 && (n < lb || n > ub)
	if ext {
		w.PutBit(outside)
	} else if outside {
		panic(fmt.Sprintf("aper: size %d outside %d..%d", n, lb, ub))
	}
	switch {
	case outside || ub < 0:
		w.PutLength(n)
		return true
	case lb == ub:
	case ub < 65536:
		w.PutConstrained(int64(n), int64(lb), int64(ub))
	default:
		w.PutLength(n)
	}
	return false
}

// PutOctetString writes an OCTET STRING with SIZE(lb..ub[, ...]); ub < 0
// means unconstrained.
func (w *Writer) PutOctetString(b []byte, lb, ub int, ext bool) {
	n := len(b)
	if ub < 0 && !ext {
		w.PutUnconstrainedOctets(b)
		return
	}
	outside := ub >= 0 && (n < lb || n > ub)
	if ext {
		w.PutBit(outside)
	}
	if outside || ub < 0 {
		w.PutUnconstrainedOctets(b)
		return
	}
	if lb == ub {
		switch {
		case ub == 0:
		case ub <= 2:
			w.PutRawBits(b, 8*n)
		default:
			w.PutAligned(b)
		}
		return
	}
	if ub < 65536 {
		w.PutConstrained(int64(n), int64(lb), int64(ub))
	} else {
		w.PutLength(n)
	}
	w.PutAligned(b)
}

// PutBitString writes a BIT STRING of nbits bits taken MSB-first from b.
func (w *Writer) PutBitString(b []byte, nbits, lb, ub int, ext bool) {
	outside := ub >= 0 && (nbits < lb || nbits > ub)
	if ext {
		w.PutBit(outside)
	}
	if outside || ub < 0 {
		w.PutLength(nbits)
		w.Align()
		w.PutRawBits(b, nbits)
		return
	}
	if lb == ub {
		switch {
		case ub == 0:
		case ub <= 16:
			w.PutRawBits(b, nbits)
		default:
			w.Align()
			w.PutRawBits(b, nbits)
		}
		return
	}
	if ub < 65536 {
		w.PutConstrained(int64(nbits), int64(lb), int64(ub))
	} else {
		w.PutLength(nbits)
	}
	w.Align()
	w.PutRawBits(b, nbits)
}

// PutPrintableString writes a PrintableString (8 bits per character in the
// ALIGNED variant) with SIZE(lb..ub[, ...]).
func (w *Writer) PutPrintableString(s string, lb, ub int, ext bool) {
	n := len(s)
	ext2 := w.PutSize(n, lb, ub, ext)
	if ext2 || ub < 0 || ub*8 > 16 {
		w.Align()
	}
	for i := 0; i < n; i++ {
		w.PutBits(uint64(s[i]), 8)
	}
}

// Reader decodes an APER bit stream.
type Reader struct {
	b   []byte
	pos int // bit offset
}

// NewReader returns a Reader over b.
func NewReader(b []byte) *Reader { return &Reader{b: b} }

// Remaining reports the number of unread bits.
func (r *Reader) Remaining() int { return 8*len(r.b) - r.pos }

// GetBit reads one bit.
func (r *Reader) GetBit() (bool, error) {
	if r.pos >= 8*len(r.b) {
		return false, ErrShort
	}
	v := r.b[r.pos/8]&(0x80>>uint(r.pos%8)) != 0
	r.pos++
	return v, nil
}

// GetBits reads n bits (n <= 64) as an unsigned integer.
func (r *Reader) GetBits(n int) (uint64, error) {
	if n > r.Remaining() {
		return 0, ErrShort
	}
	var v uint64
	for i := 0; i < n; i++ {
		v <<= 1
		if r.b[r.pos/8]&(0x80>>uint(r.pos%8)) != 0 {
			v |= 1
		}
		r.pos++
	}
	return v, nil
}

// Align skips to the next octet boundary.
func (r *Reader) Align() {
	if m := r.pos % 8; m != 0 {
		r.pos += 8 - m
	}
}

// GetAligned aligns and reads n whole octets (a copy).
func (r *Reader) GetAligned(n int) ([]byte, error) {
	r.Align()
	if n < 0 || r.pos/8+n > len(r.b) {
		return nil, ErrShort
	}
	out := make([]byte, n)
	copy(out, r.b[r.pos/8:r.pos/8+n])
	r.pos += 8 * n
	return out, nil
}

// GetRawBits reads nbits bits (no alignment), returned MSB-first and
// right-padded with zeros to whole octets.
func (r *Reader) GetRawBits(nbits int) ([]byte, error) {
	if nbits > r.Remaining() {
		return nil, ErrShort
	}
	out := make([]byte, (nbits+7)/8)
	if r.pos%8 == 0 {
		copy(out, r.b[r.pos/8:])
		if rem := nbits % 8; rem != 0 {
			out[len(out)-1] &= byte(0xff << uint(8-rem))
		}
		r.pos += nbits
		return out, nil
	}
	for i := 0; i < nbits; i++ {
		if r.b[r.pos/8]&(0x80>>uint(r.pos%8)) != 0 {
			out[i/8] |= 0x80 >> uint(i%8)
		}
		r.pos++
	}
	return out, nil
}

// GetConstrained reads a constrained whole number in lb..ub.
func (r *Reader) GetConstrained(lb, ub int64) (int64, error) {
	span := uint64(ub - lb)
	var val uint64
	var err error
	switch {
	case span == 0:
		return lb, nil
	case span < 255:
		val, err = r.GetBits(bitsFor(span))
	case span == 255:
		r.Align()
		val, err = r.GetBits(8)
	case span < 65536:
		r.Align()
		val, err = r.GetBits(16)
	default:
		maxn := octetsFor(span)
		var n uint64
		n, err = r.GetBits(bitsFor(uint64(maxn - 1)))
		if err != nil {
			return 0, err
		}
		r.Align()
		val, err = r.GetBits(8 * int(n+1))
	}
	if err != nil {
		return 0, err
	}
	if val > span {
		return 0, fmt.Errorf("aper: constrained value %d exceeds range %d..%d", val, lb, ub)
	}
	return lb + int64(val), nil
}

// getLengthFragment reads one unconstrained length determinant. If more is
// true the value is a fragment size in octets (multiple of 16K).
func (r *Reader) getLengthFragment() (n int, more bool, err error) {
	r.Align()
	b0, err := r.GetBits(8)
	if err != nil {
		return 0, false, err
	}
	switch {
	case b0&0x80 == 0:
		return int(b0), false, nil
	case b0&0xC0 == 0x80:
		b1, err := r.GetBits(8)
		if err != nil {
			return 0, false, err
		}
		return int(b0&0x3f)<<8 | int(b1), false, nil
	default:
		m := int(b0 & 0x3f)
		if m < 1 || m > 4 {
			return 0, false, fmt.Errorf("aper: bad fragment count %d", m)
		}
		return m * 16384, true, nil
	}
}

// GetLength reads a non-fragmented unconstrained length determinant.
func (r *Reader) GetLength() (int, error) {
	n, more, err := r.getLengthFragment()
	if err != nil {
		return 0, err
	}
	if more {
		return 0, errors.New("aper: unexpected fragmented length")
	}
	return n, nil
}

// GetUnconstrainedOctets reads a (possibly fragmented) length-prefixed octet sequence.
func (r *Reader) GetUnconstrainedOctets() ([]byte, error) {
	var out []byte
	for {
		n, more, err := r.getLengthFragment()
		if err != nil {
			return nil, err
		}
		b, err := r.GetAligned(n)
		if err != nil {
			return nil, err
		}
		out = append(out, b...)
		if !more {
			return out, nil
		}
	}
}

// GetOpenType reads an open type and returns its octets.
func (r *Reader) GetOpenType() ([]byte, error) { return r.GetUnconstrainedOctets() }

// GetNormallySmall reads a normally small non-negative whole number.
func (r *Reader) GetNormallySmall() (uint64, error) {
	big, err := r.GetBit()
	if err != nil {
		return 0, err
	}
	if !big {
		return r.GetBits(6)
	}
	n, err := r.GetLength()
	if err != nil {
		return 0, err
	}
	if n < 1 || n > 8 {
		return 0, errors.New("aper: bad normally-small length")
	}
	r.Align()
	return r.GetBits(8 * n)
}

// GetEnumerated reads an enumeration; extension values are returned as
// root+index.
func (r *Reader) GetEnumerated(root int, ext bool) (int, error) {
	if ext {
		e, err := r.GetBit()
		if err != nil {
			return 0, err
		}
		if e {
			v, err := r.GetNormallySmall()
			return root + int(v), err
		}
	}
	v, err := r.GetConstrained(0, int64(root-1))
	return int(v), err
}

// GetChoice reads a CHOICE index; extension alternatives return root+index
// and isExt=true (the value then follows as an open type).
func (r *Reader) GetChoice(root int, ext bool) (idx int, isExt bool, err error) {
	if ext {
		e, err := r.GetBit()
		if err != nil {
			return 0, false, err
		}
		if e {
			v, err := r.GetNormallySmall()
			return root + int(v), true, err
		}
	}
	v, err := r.GetConstrained(0, int64(root-1))
	return int(v), false, err
}

// GetSize reads the length determinant of a SIZE constraint. isExt reports
// an extension (unconstrained) length.
func (r *Reader) GetSize(lb, ub int, ext bool) (n int, isExt bool, err error) {
	if ext {
		e, err := r.GetBit()
		if err != nil {
			return 0, false, err
		}
		if e {
			n, err := r.GetLength()
			return n, true, err
		}
	}
	switch {
	case ub < 0:
		n, err = r.GetLength()
	case lb == ub:
		n = lb
	case ub < 65536:
		var v int64
		v, err = r.GetConstrained(int64(lb), int64(ub))
		n = int(v)
	default:
		n, err = r.GetLength()
	}
	return n, false, err
}

// GetOctetString reads an OCTET STRING with SIZE(lb..ub[, ...]).
func (r *Reader) GetOctetString(lb, ub int, ext bool) ([]byte, error) {
	if ub < 0 && !ext {
		return r.GetUnconstrainedOctets()
	}
	if ext {
		e, err := r.GetBit()
		if err != nil {
			return nil, err
		}
		if e {
			return r.GetUnconstrainedOctets()
		}
	}
	if ub < 0 {
		return r.GetUnconstrainedOctets()
	}
	if lb == ub {
		switch {
		case ub == 0:
			return []byte{}, nil
		case ub <= 2:
			return r.GetRawBits(8 * ub)
		default:
			return r.GetAligned(ub)
		}
	}
	var n int
	if ub < 65536 {
		v, err := r.GetConstrained(int64(lb), int64(ub))
		if err != nil {
			return nil, err
		}
		n = int(v)
	} else {
		var err error
		if n, err = r.GetLength(); err != nil {
			return nil, err
		}
	}
	return r.GetAligned(n)
}

// GetBitString reads a BIT STRING; it returns the bits MSB-first and the bit count.
func (r *Reader) GetBitString(lb, ub int, ext bool) ([]byte, int, error) {
	if ext {
		e, err := r.GetBit()
		if err != nil {
			return nil, 0, err
		}
		if e {
			n, err := r.GetLength()
			if err != nil {
				return nil, 0, err
			}
			r.Align()
			b, err := r.GetRawBits(n)
			return b, n, err
		}
	}
	if ub < 0 {
		n, err := r.GetLength()
		if err != nil {
			return nil, 0, err
		}
		r.Align()
		b, err := r.GetRawBits(n)
		return b, n, err
	}
	if lb == ub {
		if ub > 16 {
			r.Align()
		}
		b, err := r.GetRawBits(ub)
		return b, ub, err
	}
	var n int
	if ub < 65536 {
		v, err := r.GetConstrained(int64(lb), int64(ub))
		if err != nil {
			return nil, 0, err
		}
		n = int(v)
	} else {
		var err error
		if n, err = r.GetLength(); err != nil {
			return nil, 0, err
		}
	}
	r.Align()
	b, err := r.GetRawBits(n)
	return b, n, err
}

// GetPrintableString reads a PrintableString with SIZE(lb..ub[, ...]).
func (r *Reader) GetPrintableString(lb, ub int, ext bool) (string, error) {
	n, isExt, err := r.GetSize(lb, ub, ext)
	if err != nil {
		return "", err
	}
	if isExt || ub < 0 || ub*8 > 16 {
		r.Align()
	}
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		v, err := r.GetBits(8)
		if err != nil {
			return "", err
		}
		out[i] = byte(v)
	}
	return string(out), nil
}

// SkipExtensions skips the extension additions of an extensible SEQUENCE
// whose extension bit was set.
func (r *Reader) SkipExtensions() error {
	n, err := r.GetNormallySmall()
	if err != nil {
		return err
	}
	count := int(n) + 1
	present := make([]bool, count)
	for i := range present {
		if present[i], err = r.GetBit(); err != nil {
			return err
		}
	}
	for _, p := range present {
		if p {
			if _, err := r.GetOpenType(); err != nil {
				return err
			}
		}
	}
	return nil
}

// ExtField is one ProtocolExtensionField of an S1AP iE-Extensions container.
type ExtField struct {
	ID    uint16
	Crit  uint8
	Value []byte
}

// GetProtocolExtensionContainer reads an S1AP ProtocolExtensionContainer.
func (r *Reader) GetProtocolExtensionContainer() ([]ExtField, error) {
	n, err := r.GetConstrained(1, 65535)
	if err != nil {
		return nil, err
	}
	out := make([]ExtField, 0, n)
	for i := int64(0); i < n; i++ {
		id, err := r.GetConstrained(0, 65535)
		if err != nil {
			return nil, err
		}
		crit, err := r.GetConstrained(0, 2)
		if err != nil {
			return nil, err
		}
		v, err := r.GetOpenType()
		if err != nil {
			return nil, err
		}
		out = append(out, ExtField{ID: uint16(id), Crit: uint8(crit), Value: v})
	}
	return out, nil
}

// PutProtocolExtensionContainer writes an S1AP ProtocolExtensionContainer.
func (w *Writer) PutProtocolExtensionContainer(f []ExtField) {
	w.PutConstrained(int64(len(f)), 1, 65535)
	for _, e := range f {
		w.PutConstrained(int64(e.ID), 0, 65535)
		w.PutConstrained(int64(e.Crit), 0, 2)
		w.PutOpenType(e.Value)
	}
}

// PutUint64 writes INTEGER (0..18446744073709551615): a constrained whole
// number in the indefinite-length case (X.691 10.5.7.4).
func (w *Writer) PutUint64(v uint64) {
	n := octetsFor(v)
	w.PutBits(uint64(n-1), 3)
	w.Align()
	w.PutBits(v, 8*n)
}

// GetUint64 reads INTEGER (0..18446744073709551615).
func (r *Reader) GetUint64() (uint64, error) {
	n, err := r.GetBits(3)
	if err != nil {
		return 0, err
	}
	r.Align()
	return r.GetBits(8 * int(n+1))
}
