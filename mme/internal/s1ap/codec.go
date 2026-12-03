package s1ap

import (
	"encoding/binary"
	"errors"
	"fmt"

	"lodestarnetworks.co.uk/mme/internal/aper"
	"lodestarnetworks.co.uk/mme/internal/ident"
)

// IE is one ProtocolIE-Field with its value left as the raw open-type
// encoding; typed codecs below convert values on demand.
type IE struct {
	ID    uint16
	Crit  Criticality
	Value []byte
}

// PDU is an S1AP-PDU. Every S1AP message is a SEQUENCE holding a single
// ProtocolIE-Container, so the generic form covers all procedures.
type PDU struct {
	Type PDUType
	Code uint8
	Crit Criticality
	IEs  []IE
}

// New starts a PDU.
func New(t PDUType, code uint8, crit Criticality) *PDU {
	return &PDU{Type: t, Code: code, Crit: crit}
}

// Add appends an IE; a nil value is skipped so optional IEs can be passed inline.
func (p *PDU) Add(id uint16, crit Criticality, v []byte) *PDU {
	if v != nil {
		p.IEs = append(p.IEs, IE{ID: id, Crit: crit, Value: v})
	}
	return p
}

// Get returns the raw value of the first IE with the given id.
func (p *PDU) Get(id uint16) []byte {
	for i := range p.IEs {
		if p.IEs[i].ID == id {
			return p.IEs[i].Value
		}
	}
	return nil
}

// Has reports whether the IE is present.
func (p *PDU) Has(id uint16) bool { return p.Get(id) != nil }

// Name returns e.g. "InitialContextSetup/Successful".
func (p *PDU) Name() string {
	t := [...]string{"Initiating", "Successful", "Unsuccessful"}
	return ProcName(p.Code) + "/" + t[p.Type%3]
}

// Encode serialises the PDU in APER.
func (p *PDU) Encode() []byte {
	var iw aper.Writer
	iw.PutBit(false)
	iw.PutConstrained(int64(len(p.IEs)), 0, 65535)
	for _, ie := range p.IEs {
		iw.PutConstrained(int64(ie.ID), 0, 65535)
		iw.PutConstrained(int64(ie.Crit), 0, 2)
		iw.PutOpenType(ie.Value)
	}
	var w aper.Writer
	w.PutChoice(int(p.Type), 3, true)
	w.PutConstrained(int64(p.Code), 0, 255)
	w.PutConstrained(int64(p.Crit), 0, 2)
	w.PutOpenType(iw.Finish())
	return w.Finish()
}

// ErrUnsupported is returned for PDU alternatives outside the root.
var ErrUnsupported = errors.New("s1ap: unsupported PDU alternative")

// Decode parses an S1AP-PDU.
func Decode(b []byte) (*PDU, error) {
	r := aper.NewReader(b)
	idx, ext, err := r.GetChoice(3, true)
	if err != nil {
		return nil, err
	}
	if ext {
		return nil, ErrUnsupported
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
	p := &PDU{Type: PDUType(idx), Code: uint8(code), Crit: Criticality(crit)}
	vr := aper.NewReader(val)
	if _, err := vr.GetBit(); err != nil {
		return nil, err
	}
	n, err := vr.GetConstrained(0, 65535)
	if err != nil {
		return nil, err
	}
	for i := int64(0); i < n; i++ {
		id, err := vr.GetConstrained(0, 65535)
		if err != nil {
			return nil, fmt.Errorf("s1ap: IE %d id: %w", i, err)
		}
		c, err := vr.GetConstrained(0, 2)
		if err != nil {
			return nil, err
		}
		v, err := vr.GetOpenType()
		if err != nil {
			return nil, fmt.Errorf("s1ap: IE %d value: %w", id, err)
		}
		p.IEs = append(p.IEs, IE{ID: uint16(id), Crit: Criticality(c), Value: v})
	}
	return p, nil
}

func enc(f func(w *aper.Writer)) []byte {
	var w aper.Writer
	f(&w)
	return w.Finish()
}

// skipTail consumes an optional iE-Extensions container and extension
// additions of a SEQUENCE.
func skipTail(r *aper.Reader, hasExtIEs, extBit bool) error {
	if hasExtIEs {
		if _, err := r.GetProtocolExtensionContainer(); err != nil {
			return err
		}
	}
	if extBit {
		return r.SkipExtensions()
	}
	return nil
}

// errs collects the first error of a sequence of reads.
type errs struct{ err error }

func (e *errs) bit(r *aper.Reader) bool {
	if e.err != nil {
		return false
	}
	v, err := r.GetBit()
	e.err = err
	return v
}

func (e *errs) num(r *aper.Reader, lb, ub int64) int64 {
	if e.err != nil {
		return lb
	}
	v, err := r.GetConstrained(lb, ub)
	e.err = err
	return v
}

func (e *errs) enum(r *aper.Reader, root int, ext bool) int {
	if e.err != nil {
		return 0
	}
	v, err := r.GetEnumerated(root, ext)
	e.err = err
	return v
}

func (e *errs) octets(r *aper.Reader, lb, ub int, ext bool) []byte {
	if e.err != nil {
		return nil
	}
	v, err := r.GetOctetString(lb, ub, ext)
	e.err = err
	return v
}

func (e *errs) bits(r *aper.Reader, lb, ub int, ext bool) ([]byte, int) {
	if e.err != nil {
		return nil, 0
	}
	v, n, err := r.GetBitString(lb, ub, ext)
	e.err = err
	return v, n
}

func (e *errs) tail(r *aper.Reader, hasExtIEs, extBit bool) {
	if e.err == nil {
		e.err = skipTail(r, hasExtIEs, extBit)
	}
}

// ---- primitive IE codecs ----

func putPLMN(w *aper.Writer, p ident.PLMN) { w.PutOctetString(p[:], 3, 3, false) }

func (e *errs) plmn(r *aper.Reader) ident.PLMN {
	var p ident.PLMN
	copy(p[:], e.octets(r, 3, 3, false))
	return p
}

// EncMMEUEID encodes MME-UE-S1AP-ID.
func EncMMEUEID(v uint32) []byte {
	return enc(func(w *aper.Writer) { w.PutConstrained(int64(v), 0, 0xffffffff) })
}

// DecMMEUEID decodes MME-UE-S1AP-ID.
func DecMMEUEID(b []byte) (uint32, error) {
	v, err := aper.NewReader(b).GetConstrained(0, 0xffffffff)
	return uint32(v), err
}

// EncENBUEID encodes ENB-UE-S1AP-ID.
func EncENBUEID(v uint32) []byte {
	return enc(func(w *aper.Writer) { w.PutConstrained(int64(v), 0, 0xffffff) })
}

// DecENBUEID decodes ENB-UE-S1AP-ID.
func DecENBUEID(b []byte) (uint32, error) {
	v, err := aper.NewReader(b).GetConstrained(0, 0xffffff)
	return uint32(v), err
}

// EncOctets encodes an unconstrained OCTET STRING (NAS-PDU, UERadioCapability,
// transparent containers).
func EncOctets(b []byte) []byte {
	return enc(func(w *aper.Writer) { w.PutOctetString(b, 0, -1, false) })
}

// DecOctets decodes an unconstrained OCTET STRING.
func DecOctets(b []byte) ([]byte, error) { return aper.NewReader(b).GetOctetString(0, -1, false) }

func putTAI(w *aper.Writer, t ident.TAI) {
	w.PutBit(false)
	w.PutBit(false)
	putPLMN(w, t.PLMN)
	w.PutOctetString([]byte{byte(t.TAC >> 8), byte(t.TAC)}, 2, 2, false)
}

func (e *errs) tai(r *aper.Reader) ident.TAI {
	ext, opt := e.bit(r), e.bit(r)
	t := ident.TAI{PLMN: e.plmn(r)}
	if tac := e.octets(r, 2, 2, false); len(tac) == 2 {
		t.TAC = binary.BigEndian.Uint16(tac)
	}
	e.tail(r, opt, ext)
	return t
}

// EncTAI encodes a TAI IE value.
func EncTAI(t ident.TAI) []byte { return enc(func(w *aper.Writer) { putTAI(w, t) }) }

// DecTAI decodes a TAI IE value.
func DecTAI(b []byte) (ident.TAI, error) {
	var e errs
	t := e.tai(aper.NewReader(b))
	return t, e.err
}

func putECGI(w *aper.Writer, c ident.ECGI) {
	w.PutBit(false)
	w.PutBit(false)
	putPLMN(w, c.PLMN)
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], c.ECI<<4)
	w.PutBitString(b[:], 28, 28, 28, false)
}

func (e *errs) ecgi(r *aper.Reader) ident.ECGI {
	ext, opt := e.bit(r), e.bit(r)
	c := ident.ECGI{PLMN: e.plmn(r)}
	if b, _ := e.bits(r, 28, 28, false); len(b) == 4 {
		c.ECI = binary.BigEndian.Uint32(b) >> 4
	}
	e.tail(r, opt, ext)
	return c
}

// EncECGI encodes EUTRAN-CGI.
func EncECGI(c ident.ECGI) []byte { return enc(func(w *aper.Writer) { putECGI(w, c) }) }

// DecECGI decodes EUTRAN-CGI.
func DecECGI(b []byte) (ident.ECGI, error) {
	var e errs
	c := e.ecgi(aper.NewReader(b))
	return c, e.err
}

// EncRRCCause encodes RRC-Establishment-Cause.
func EncRRCCause(v uint8) []byte {
	return enc(func(w *aper.Writer) { w.PutEnumerated(int(v), 5, true) })
}

// DecRRCCause decodes RRC-Establishment-Cause.
func DecRRCCause(b []byte) (uint8, error) {
	v, err := aper.NewReader(b).GetEnumerated(5, true)
	return uint8(v), err
}

// STMSI is the S-TMSI (MMEC + M-TMSI).
type STMSI struct {
	MMEC  uint8
	MTMSI uint32
}

// EncSTMSI encodes S-TMSI.
func EncSTMSI(s STMSI) []byte { return enc(func(w *aper.Writer) { putSTMSI(w, s) }) }

func putSTMSI(w *aper.Writer, s STMSI) {
	w.PutBit(false)
	w.PutBit(false)
	w.PutOctetString([]byte{s.MMEC}, 1, 1, false)
	var m [4]byte
	binary.BigEndian.PutUint32(m[:], s.MTMSI)
	w.PutOctetString(m[:], 4, 4, false)
}

func (e *errs) stmsi(r *aper.Reader) STMSI {
	ext, opt := e.bit(r), e.bit(r)
	var s STMSI
	if c := e.octets(r, 1, 1, false); len(c) == 1 {
		s.MMEC = c[0]
	}
	if m := e.octets(r, 4, 4, false); len(m) == 4 {
		s.MTMSI = binary.BigEndian.Uint32(m)
	}
	e.tail(r, opt, ext)
	return s
}

// DecSTMSI decodes S-TMSI.
func DecSTMSI(b []byte) (STMSI, error) {
	var e errs
	s := e.stmsi(aper.NewReader(b))
	return s, e.err
}

func putGUMMEI(w *aper.Writer, g ident.GUMMEI) {
	w.PutBit(false)
	w.PutBit(false)
	putPLMN(w, g.PLMN)
	w.PutOctetString([]byte{byte(g.MMEGI >> 8), byte(g.MMEGI)}, 2, 2, false)
	w.PutOctetString([]byte{g.MMEC}, 1, 1, false)
}

func (e *errs) gummei(r *aper.Reader) ident.GUMMEI {
	ext, opt := e.bit(r), e.bit(r)
	g := ident.GUMMEI{PLMN: e.plmn(r)}
	if b := e.octets(r, 2, 2, false); len(b) == 2 {
		g.MMEGI = binary.BigEndian.Uint16(b)
	}
	if b := e.octets(r, 1, 1, false); len(b) == 1 {
		g.MMEC = b[0]
	}
	e.tail(r, opt, ext)
	return g
}

// EncGUMMEI encodes GUMMEI.
func EncGUMMEI(g ident.GUMMEI) []byte { return enc(func(w *aper.Writer) { putGUMMEI(w, g) }) }

// DecGUMMEI decodes GUMMEI.
func DecGUMMEI(b []byte) (ident.GUMMEI, error) {
	var e errs
	g := e.gummei(aper.NewReader(b))
	return g, e.err
}

// GlobalENBID identifies an eNodeB. Kind: 0 macro (20 bit), 1 home (28),
// 2 short macro (18), 3 long macro (21).
type GlobalENBID struct {
	PLMN ident.PLMN `json:"plmn"`
	Kind uint8      `json:"kind"`
	ID   uint32     `json:"id"`
}

var enbIDBits = [4]int{20, 28, 18, 21}

func (g GlobalENBID) String() string {
	k := [...]string{"macro", "home", "short-macro", "long-macro"}
	return fmt.Sprintf("%s/%s:%d", g.PLMN, k[g.Kind%4], g.ID)
}

func putENBIDBits(w *aper.Writer, kind uint8, id uint32) {
	n := enbIDBits[kind%4]
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], id<<uint(32-n))
	w.PutBitString(b[:], n, n, n, false)
}

func putGlobalENBID(w *aper.Writer, g GlobalENBID) {
	w.PutBit(false)
	w.PutBit(false)
	putPLMN(w, g.PLMN)
	w.PutChoice(int(g.Kind), 2, true)
	if g.Kind < 2 {
		putENBIDBits(w, g.Kind, g.ID)
	} else {
		w.PutOpenType(enc(func(iw *aper.Writer) { putENBIDBits(iw, g.Kind, g.ID) }))
	}
}

func (e *errs) globalENBID(r *aper.Reader) GlobalENBID {
	ext, opt := e.bit(r), e.bit(r)
	g := GlobalENBID{PLMN: e.plmn(r)}
	if e.err != nil {
		return g
	}
	idx, isExt, err := r.GetChoice(2, true)
	if err != nil {
		e.err = err
		return g
	}
	if idx > 3 {
		e.err = fmt.Errorf("s1ap: unknown ENB-ID alternative %d", idx)
		return g
	}
	g.Kind = uint8(idx)
	n := enbIDBits[idx]
	src := r
	if isExt {
		ot, err := r.GetOpenType()
		if err != nil {
			e.err = err
			return g
		}
		src = aper.NewReader(ot)
	}
	b, _ := e.bits(src, n, n, false)
	if len(b) > 0 {
		var full [4]byte
		copy(full[:], b)
		g.ID = binary.BigEndian.Uint32(full[:]) >> uint(32-n)
	}
	e.tail(r, opt, ext)
	return g
}

// EncGlobalENBID encodes Global-ENB-ID.
func EncGlobalENBID(g GlobalENBID) []byte { return enc(func(w *aper.Writer) { putGlobalENBID(w, g) }) }

// DecGlobalENBID decodes Global-ENB-ID.
func DecGlobalENBID(b []byte) (GlobalENBID, error) {
	var e errs
	g := e.globalENBID(aper.NewReader(b))
	return g, e.err
}

// EncName encodes ENBname / MMEname (PrintableString SIZE(1..150, ...)).
func EncName(s string) []byte {
	if s == "" {
		return nil
	}
	if len(s) > 150 {
		s = s[:150]
	}
	return enc(func(w *aper.Writer) { w.PutPrintableString(s, 1, 150, true) })
}

// DecName decodes ENBname / MMEname.
func DecName(b []byte) (string, error) { return aper.NewReader(b).GetPrintableString(1, 150, true) }

// SupportedTA is one SupportedTAs-Item.
type SupportedTA struct {
	TAC   uint16       `json:"tac"`
	PLMNs []ident.PLMN `json:"plmns"`
}

// EncSupportedTAs encodes SupportedTAs.
func EncSupportedTAs(tas []SupportedTA) []byte {
	return enc(func(w *aper.Writer) {
		w.PutSize(len(tas), 1, 256, false)
		for _, t := range tas {
			w.PutBit(false)
			w.PutBit(false)
			w.PutOctetString([]byte{byte(t.TAC >> 8), byte(t.TAC)}, 2, 2, false)
			w.PutSize(len(t.PLMNs), 1, 6, false)
			for _, p := range t.PLMNs {
				putPLMN(w, p)
			}
		}
	})
}

// DecSupportedTAs decodes SupportedTAs.
func DecSupportedTAs(b []byte) ([]SupportedTA, error) {
	r := aper.NewReader(b)
	var e errs
	n := e.num(r, 1, 256)
	var out []SupportedTA
	for i := int64(0); i < n && e.err == nil; i++ {
		ext, opt := e.bit(r), e.bit(r)
		var t SupportedTA
		if tac := e.octets(r, 2, 2, false); len(tac) == 2 {
			t.TAC = binary.BigEndian.Uint16(tac)
		}
		m := e.num(r, 1, 6)
		for j := int64(0); j < m && e.err == nil; j++ {
			t.PLMNs = append(t.PLMNs, e.plmn(r))
		}
		e.tail(r, opt, ext)
		out = append(out, t)
	}
	return out, e.err
}

// EncPagingDRX encodes PagingDRX (0=v32,1=v64,2=v128,3=v256).
func EncPagingDRX(v uint8) []byte {
	return enc(func(w *aper.Writer) { w.PutEnumerated(int(v), 4, true) })
}

// DecPagingDRX decodes PagingDRX.
func DecPagingDRX(b []byte) (uint8, error) {
	v, err := aper.NewReader(b).GetEnumerated(4, true)
	return uint8(v), err
}

// ServedGUMMEI is one ServedGUMMEIsItem.
type ServedGUMMEI struct {
	PLMNs  []ident.PLMN
	MMEGIs []uint16
	MMECs  []uint8
}

// EncServedGUMMEIs encodes ServedGUMMEIs.
func EncServedGUMMEIs(items []ServedGUMMEI) []byte {
	return enc(func(w *aper.Writer) {
		w.PutSize(len(items), 1, 8, false)
		for _, it := range items {
			w.PutBit(false)
			w.PutBit(false)
			w.PutSize(len(it.PLMNs), 1, 32, false)
			for _, p := range it.PLMNs {
				putPLMN(w, p)
			}
			w.PutSize(len(it.MMEGIs), 1, 65535, false)
			for _, g := range it.MMEGIs {
				w.PutOctetString([]byte{byte(g >> 8), byte(g)}, 2, 2, false)
			}
			w.PutSize(len(it.MMECs), 1, 256, false)
			for _, c := range it.MMECs {
				w.PutOctetString([]byte{c}, 1, 1, false)
			}
		}
	})
}

// DecServedGUMMEIs decodes ServedGUMMEIs.
func DecServedGUMMEIs(b []byte) ([]ServedGUMMEI, error) {
	r := aper.NewReader(b)
	var e errs
	n := e.num(r, 1, 8)
	var out []ServedGUMMEI
	for i := int64(0); i < n && e.err == nil; i++ {
		ext, opt := e.bit(r), e.bit(r)
		var it ServedGUMMEI
		for j, m := int64(0), e.num(r, 1, 32); j < m && e.err == nil; j++ {
			it.PLMNs = append(it.PLMNs, e.plmn(r))
		}
		for j, m := int64(0), e.num(r, 1, 65535); j < m && e.err == nil; j++ {
			if g := e.octets(r, 2, 2, false); len(g) == 2 {
				it.MMEGIs = append(it.MMEGIs, binary.BigEndian.Uint16(g))
			}
		}
		for j, m := int64(0), e.num(r, 1, 256); j < m && e.err == nil; j++ {
			if c := e.octets(r, 1, 1, false); len(c) == 1 {
				it.MMECs = append(it.MMECs, c[0])
			}
		}
		e.tail(r, opt, ext)
		out = append(out, it)
	}
	return out, e.err
}

// EncU8 encodes INTEGER (0..255) (RelativeMMECapacity).
func EncU8(v uint8) []byte { return enc(func(w *aper.Writer) { w.PutConstrained(int64(v), 0, 255) }) }

// DecU8 decodes INTEGER (0..255).
func DecU8(b []byte) (uint8, error) {
	v, err := aper.NewReader(b).GetConstrained(0, 255)
	return uint8(v), err
}

func putCause(w *aper.Writer, c Cause) {
	g := c.Group
	if g > 4 {
		g = CauseMisc
	}
	w.PutChoice(int(g), 5, true)
	w.PutEnumerated(int(c.Value), causeRoot[g], true)
}

func (e *errs) cause(r *aper.Reader) Cause {
	if e.err != nil {
		return Cause{}
	}
	g, isExt, err := r.GetChoice(5, true)
	if err != nil {
		e.err = err
		return Cause{}
	}
	if isExt || g > 4 {
		_, e.err = r.GetOpenType()
		return Cause{Group: CauseMisc, Value: MiscUnspecified}
	}
	v := e.enum(r, causeRoot[g], true)
	return Cause{Group: uint8(g), Value: uint8(v)}
}

// EncCause encodes Cause.
func EncCause(c Cause) []byte { return enc(func(w *aper.Writer) { putCause(w, c) }) }

// DecCause decodes Cause.
func DecCause(b []byte) (Cause, error) {
	var e errs
	c := e.cause(aper.NewReader(b))
	return c, e.err
}

// EncTimeToWait encodes TimeToWait (0=1s,1=2s,2=5s,3=10s,4=20s,5=60s).
func EncTimeToWait(v uint8) []byte {
	return enc(func(w *aper.Writer) { w.PutEnumerated(int(v), 6, true) })
}

const maxBitRate = 10000000000

func clampRate(v uint64) int64 {
	if v > maxBitRate {
		return maxBitRate
	}
	return int64(v)
}

// EncUEAMBR encodes UEAggregateMaximumBitrate (bits per second). Rates
// above 10 Gbit/s use the Rel-15 extended UE-AMBR extensions.
func EncUEAMBR(dl, ul uint64) []byte {
	var ext []aper.ExtField
	if dl > maxBitRate {
		ext = append(ext, aper.ExtField{ID: IDExtendedUEAMBRDL, Crit: uint8(Ignore), Value: extendedBitRate(dl)})
	}
	if ul > maxBitRate {
		ext = append(ext, aper.ExtField{ID: IDExtendedUEAMBRUL, Crit: uint8(Ignore), Value: extendedBitRate(ul)})
	}
	return enc(func(w *aper.Writer) {
		w.PutBit(false)
		w.PutBit(len(ext) > 0)
		w.PutConstrained(clampRate(dl), 0, maxBitRate)
		w.PutConstrained(clampRate(ul), 0, maxBitRate)
		if len(ext) > 0 {
			w.PutProtocolExtensionContainer(ext)
		}
	})
}

// DecUEAMBR decodes UEAggregateMaximumBitrate, including extended rates.
func DecUEAMBR(b []byte) (dl, ul uint64, err error) {
	r := aper.NewReader(b)
	var e errs
	ext, opt := e.bit(r), e.bit(r)
	dl = uint64(e.num(r, 0, maxBitRate))
	ul = uint64(e.num(r, 0, maxBitRate))
	if e.err != nil {
		return 0, 0, e.err
	}
	if opt {
		fields, err := r.GetProtocolExtensionContainer()
		if err != nil {
			return 0, 0, err
		}
		for _, f := range fields {
			fr := aper.NewReader(f.Value)
			if _, err := fr.GetBit(); err != nil {
				continue
			}
			v, err := fr.GetConstrained(10000000001, 4000000000000)
			if err != nil {
				continue
			}
			switch f.ID {
			case IDExtendedUEAMBRDL:
				dl = uint64(v)
			case IDExtendedUEAMBRUL:
				ul = uint64(v)
			}
		}
		opt = false
	}
	e.tail(r, opt, ext)
	return dl, ul, e.err
}

// QoS is E-RABLevelQoSParameters. PCI/PVI use S1AP semantics:
// PCI true = may-trigger-pre-emption, PVI true = pre-emptable.
type QoS struct {
	QCI uint8 `json:"qci"`
	PL  uint8 `json:"priority_level"`
	PCI bool  `json:"pci"`
	PVI bool  `json:"pvi"`
	GBR *GBR  `json:"gbr,omitempty"`
}

// GBR carries GBR-QosInformation in bits per second.
type GBR struct {
	MBRDL uint64 `json:"mbr_dl"`
	MBRUL uint64 `json:"mbr_ul"`
	GBRDL uint64 `json:"gbr_dl"`
	GBRUL uint64 `json:"gbr_ul"`
}

func putQoS(w *aper.Writer, q *QoS) {
	if q == nil {
		q = &QoS{QCI: 9, PL: 15}
	}
	w.PutBit(false)
	w.PutBit(q.GBR != nil)
	w.PutBit(false)
	w.PutConstrained(int64(q.QCI), 0, 255)
	// AllocationAndRetentionPriority
	w.PutBit(false)
	w.PutBit(false)
	w.PutConstrained(int64(q.PL&0xf), 0, 15)
	w.PutEnumerated(b2i(q.PCI), 2, false)
	w.PutEnumerated(b2i(q.PVI), 2, false)
	if g := q.GBR; g != nil {
		w.PutBit(false)
		w.PutBit(false)
		for _, v := range []uint64{g.MBRDL, g.MBRUL, g.GBRDL, g.GBRUL} {
			w.PutConstrained(clampRate(v), 0, maxBitRate)
		}
	}
}

func (e *errs) qos(r *aper.Reader) *QoS {
	q := &QoS{}
	ext, hasGBR, opt := e.bit(r), e.bit(r), e.bit(r)
	q.QCI = uint8(e.num(r, 0, 255))
	aext, aopt := e.bit(r), e.bit(r)
	q.PL = uint8(e.num(r, 0, 15))
	q.PCI = e.enum(r, 2, false) == 1
	q.PVI = e.enum(r, 2, false) == 1
	e.tail(r, aopt, aext)
	if hasGBR {
		gext, gopt := e.bit(r), e.bit(r)
		q.GBR = &GBR{
			MBRDL: uint64(e.num(r, 0, maxBitRate)), MBRUL: uint64(e.num(r, 0, maxBitRate)),
			GBRDL: uint64(e.num(r, 0, maxBitRate)), GBRUL: uint64(e.num(r, 0, maxBitRate)),
		}
		e.tail(r, gopt, gext)
	}
	e.tail(r, opt, ext)
	return q
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func putTLA(w *aper.Writer, a []byte) { w.PutBitString(a, 8*len(a), 1, 160, true) }

func (e *errs) tla(r *aper.Reader) []byte {
	b, n := e.bits(r, 1, 160, true)
	if e.err == nil && n%8 != 0 {
		e.err = fmt.Errorf("s1ap: transport address of %d bits", n)
	}
	return b
}

func putTEID(w *aper.Writer, t uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], t)
	w.PutOctetString(b[:], 4, 4, false)
}

func (e *errs) teid(r *aper.Reader) uint32 {
	if b := e.octets(r, 4, 4, false); len(b) == 4 {
		return binary.BigEndian.Uint32(b)
	}
	return 0
}

func putERABID(w *aper.Writer, id uint8) {
	w.PutBit(false)
	w.PutConstrained(int64(id&0xf), 0, 15)
}

func (e *errs) erabID(r *aper.Reader) uint8 {
	if ext := e.bit(r); ext && e.err == nil {
		// extension value: unconstrained integer
		n, err := r.GetLength()
		if err != nil {
			e.err = err
			return 0
		}
		b, err := r.GetAligned(n)
		e.err = err
		if len(b) > 0 {
			return b[len(b)-1]
		}
		return 0
	}
	return uint8(e.num(r, 0, 15))
}

// ERAB is the union of the E-RAB item flavours used by S1AP procedures.
type ERAB struct {
	ID     uint8
	QoS    *QoS
	Addr   []byte
	TEID   uint32
	NAS    []byte
	Cause  Cause
	DLAddr []byte
	DLTEID uint32
	ULAddr []byte
	ULTEID uint32
}

// ItemKind selects the ASN.1 shape of an E-RAB item.
type ItemKind int

// E-RAB item shapes.
const (
	KindSetupCtxtReq   ItemKind = iota // id, qos, addr, teid, nas?
	KindSetupBearerReq                 // id, qos, addr, teid, nas
	KindSetupRes                       // id, addr, teid (CtxtSURes, BearerSURes, ToBeSwitchedDL/UL)
	KindModifyReq                      // id, qos, nas
	KindIDOnly                         // id (ModifyRes, ReleaseBearerRelComp)
	KindWithCause                      // id, cause (E-RABItem and failed-to-setup items)
	KindHOReq                          // id, addr, teid, qos
	KindAdmitted                       // id, addr, teid, dl?, ul?
	KindDataFwd                        // id, dl?, ul?
)

func encERAB(k ItemKind, e *ERAB) []byte {
	return enc(func(w *aper.Writer) {
		w.PutBit(false)
		switch k {
		case KindSetupCtxtReq:
			w.PutBit(e.NAS != nil)
			w.PutBit(false)
		case KindAdmitted, KindDataFwd:
			w.PutBit(e.DLAddr != nil)
			w.PutBit(e.DLAddr != nil)
			w.PutBit(e.ULAddr != nil)
			w.PutBit(e.ULAddr != nil)
			w.PutBit(false)
		default:
			w.PutBit(false)
		}
		putERABID(w, e.ID)
		switch k {
		case KindSetupCtxtReq, KindSetupBearerReq:
			putQoS(w, e.QoS)
			putTLA(w, e.Addr)
			putTEID(w, e.TEID)
			if e.NAS != nil || k == KindSetupBearerReq {
				w.PutOctetString(e.NAS, 0, -1, false)
			}
		case KindSetupRes:
			putTLA(w, e.Addr)
			putTEID(w, e.TEID)
		case KindModifyReq:
			putQoS(w, e.QoS)
			w.PutOctetString(e.NAS, 0, -1, false)
		case KindWithCause:
			putCause(w, e.Cause)
		case KindHOReq:
			putTLA(w, e.Addr)
			putTEID(w, e.TEID)
			putQoS(w, e.QoS)
		case KindAdmitted, KindDataFwd:
			if k == KindAdmitted {
				putTLA(w, e.Addr)
				putTEID(w, e.TEID)
			}
			if e.DLAddr != nil {
				putTLA(w, e.DLAddr)
				putTEID(w, e.DLTEID)
			}
			if e.ULAddr != nil {
				putTLA(w, e.ULAddr)
				putTEID(w, e.ULTEID)
			}
		}
	})
}

func decERAB(k ItemKind, b []byte) (ERAB, error) {
	r := aper.NewReader(b)
	var e errs
	var x ERAB
	ext := e.bit(r)
	var hasNAS, hasDLA, hasDLT, hasULA, hasULT, hasExt bool
	switch k {
	case KindSetupCtxtReq:
		hasNAS, hasExt = e.bit(r), e.bit(r)
	case KindAdmitted, KindDataFwd:
		hasDLA, hasDLT, hasULA, hasULT, hasExt = e.bit(r), e.bit(r), e.bit(r), e.bit(r), e.bit(r)
	default:
		hasExt = e.bit(r)
	}
	x.ID = e.erabID(r)
	switch k {
	case KindSetupCtxtReq, KindSetupBearerReq:
		x.QoS = e.qos(r)
		x.Addr = e.tla(r)
		x.TEID = e.teid(r)
		if hasNAS || k == KindSetupBearerReq {
			x.NAS = e.octets(r, 0, -1, false)
		}
	case KindSetupRes:
		x.Addr = e.tla(r)
		x.TEID = e.teid(r)
	case KindModifyReq:
		x.QoS = e.qos(r)
		x.NAS = e.octets(r, 0, -1, false)
	case KindWithCause:
		x.Cause = e.cause(r)
	case KindHOReq:
		x.Addr = e.tla(r)
		x.TEID = e.teid(r)
		x.QoS = e.qos(r)
	case KindAdmitted, KindDataFwd:
		if k == KindAdmitted {
			x.Addr = e.tla(r)
			x.TEID = e.teid(r)
		}
		if hasDLA {
			x.DLAddr = e.tla(r)
		}
		if hasDLT {
			x.DLTEID = e.teid(r)
		}
		if hasULA {
			x.ULAddr = e.tla(r)
		}
		if hasULT {
			x.ULTEID = e.teid(r)
		}
	}
	e.tail(r, hasExt, ext)
	return x, e.err
}

// EncContainerList encodes a ProtocolIE-ContainerList of single-IE items
// (SIZE(1..256)).
func EncContainerList(itemID uint16, crit Criticality, items [][]byte) []byte {
	if len(items) == 0 {
		return nil
	}
	return enc(func(w *aper.Writer) {
		w.PutSize(len(items), 1, 256, false)
		for _, it := range items {
			w.PutConstrained(int64(itemID), 0, 65535)
			w.PutConstrained(int64(crit), 0, 2)
			w.PutOpenType(it)
		}
	})
}

// DecContainerList decodes a ProtocolIE-ContainerList.
func DecContainerList(b []byte) ([]IE, error) {
	r := aper.NewReader(b)
	var e errs
	n := e.num(r, 1, 256)
	var out []IE
	for i := int64(0); i < n && e.err == nil; i++ {
		id := e.num(r, 0, 65535)
		c := e.num(r, 0, 2)
		if e.err != nil {
			break
		}
		v, err := r.GetOpenType()
		if err != nil {
			return nil, err
		}
		out = append(out, IE{ID: uint16(id), Crit: Criticality(c), Value: v})
	}
	return out, e.err
}

// EncERABList encodes an E-RAB list of the given item shape.
func EncERABList(itemID uint16, crit Criticality, k ItemKind, items []ERAB) []byte {
	enc := make([][]byte, len(items))
	for i := range items {
		enc[i] = encERAB(k, &items[i])
	}
	return EncContainerList(itemID, crit, enc)
}

// DecERABList decodes an E-RAB list of the given item shape.
func DecERABList(b []byte, k ItemKind) ([]ERAB, error) {
	if b == nil {
		return nil, nil
	}
	ies, err := DecContainerList(b)
	if err != nil {
		return nil, err
	}
	out := make([]ERAB, 0, len(ies))
	for _, ie := range ies {
		x, err := decERAB(k, ie.Value)
		if err != nil {
			return nil, fmt.Errorf("s1ap: E-RAB item %d: %w", ie.ID, err)
		}
		out = append(out, x)
	}
	return out, nil
}

// UESecCaps carries the UE security capabilities (16-bit masks; the most
// significant bit is 128-EEA1 / 128-EIA1).
type UESecCaps struct {
	EEA uint16
	EIA uint16
}

// EncUESecCaps encodes UESecurityCapabilities.
func EncUESecCaps(c UESecCaps) []byte {
	return enc(func(w *aper.Writer) {
		w.PutBit(false)
		w.PutBit(false)
		w.PutBitString([]byte{byte(c.EEA >> 8), byte(c.EEA)}, 16, 16, 16, true)
		w.PutBitString([]byte{byte(c.EIA >> 8), byte(c.EIA)}, 16, 16, 16, true)
	})
}

// DecUESecCaps decodes UESecurityCapabilities.
func DecUESecCaps(b []byte) (UESecCaps, error) {
	r := aper.NewReader(b)
	var e errs
	ext, opt := e.bit(r), e.bit(r)
	var c UESecCaps
	if v, _ := e.bits(r, 16, 16, true); len(v) >= 2 {
		c.EEA = binary.BigEndian.Uint16(v)
	}
	if v, _ := e.bits(r, 16, 16, true); len(v) >= 2 {
		c.EIA = binary.BigEndian.Uint16(v)
	}
	e.tail(r, opt, ext)
	return c, e.err
}

// EncSecurityKey encodes SecurityKey (256-bit K_eNB).
func EncSecurityKey(k []byte) []byte {
	return enc(func(w *aper.Writer) { w.PutBitString(k, 256, 256, 256, false) })
}

// DecSecurityKey decodes SecurityKey.
func DecSecurityKey(b []byte) ([]byte, error) {
	k, _, err := aper.NewReader(b).GetBitString(256, 256, false)
	return k, err
}

// EncUES1APIDs encodes UE-S1AP-IDs (pair if enb is non-nil).
func EncUES1APIDs(mme uint32, enb *uint32) []byte {
	return enc(func(w *aper.Writer) {
		if enb == nil {
			w.PutChoice(1, 2, true)
			w.PutConstrained(int64(mme), 0, 0xffffffff)
			return
		}
		w.PutChoice(0, 2, true)
		w.PutBit(false)
		w.PutBit(false)
		w.PutConstrained(int64(mme), 0, 0xffffffff)
		w.PutConstrained(int64(*enb), 0, 0xffffff)
	})
}

// DecUES1APIDs decodes UE-S1AP-IDs.
func DecUES1APIDs(b []byte) (mme, enb uint32, hasENB bool, err error) {
	r := aper.NewReader(b)
	idx, isExt, err := r.GetChoice(2, true)
	if err != nil || isExt {
		return 0, 0, false, errors.Join(err, ErrUnsupported)
	}
	var e errs
	if idx == 1 {
		mme = uint32(e.num(r, 0, 0xffffffff))
		return mme, 0, false, e.err
	}
	ext, opt := e.bit(r), e.bit(r)
	mme = uint32(e.num(r, 0, 0xffffffff))
	enb = uint32(e.num(r, 0, 0xffffff))
	e.tail(r, opt, ext)
	return mme, enb, true, e.err
}

// EncUEIdentityIndex encodes UEIdentityIndexValue (IMSI mod 1024).
func EncUEIdentityIndex(v uint16) []byte {
	return enc(func(w *aper.Writer) {
		x := (v & 0x3ff) << 6
		w.PutBitString([]byte{byte(x >> 8), byte(x)}, 10, 10, 10, false)
	})
}

// EncUEPagingIDSTMSI encodes UEPagingID with an S-TMSI.
func EncUEPagingIDSTMSI(s STMSI) []byte {
	return enc(func(w *aper.Writer) {
		w.PutChoice(0, 2, true)
		putSTMSI(w, s)
	})
}

// EncUEPagingIDIMSI encodes UEPagingID with an IMSI (TBCD digits).
func EncUEPagingIDIMSI(imsi string) []byte {
	return enc(func(w *aper.Writer) {
		w.PutChoice(1, 2, true)
		w.PutOctetString(ident.EncodeTBCD(imsi), 3, 8, false)
	})
}

// DecUEPagingID decodes UEPagingID.
func DecUEPagingID(b []byte) (s *STMSI, imsi string, err error) {
	r := aper.NewReader(b)
	idx, isExt, err := r.GetChoice(2, true)
	if err != nil || isExt {
		return nil, "", errors.Join(err, ErrUnsupported)
	}
	var e errs
	if idx == 0 {
		v := e.stmsi(r)
		return &v, "", e.err
	}
	return nil, ident.DecodeTBCD(e.octets(r, 3, 8, false)), e.err
}

// EncCNDomain encodes CNDomain (0=ps, 1=cs).
func EncCNDomain(v uint8) []byte {
	return enc(func(w *aper.Writer) { w.PutEnumerated(int(v), 2, false) })
}

// EncTAIList encodes the paging TAIList.
func EncTAIList(tais []ident.TAI) []byte {
	items := make([][]byte, len(tais))
	for i, t := range tais {
		t := t
		items[i] = enc(func(w *aper.Writer) {
			w.PutBit(false)
			w.PutBit(false)
			putTAI(w, t)
		})
	}
	return EncContainerList(IDTAIItem, Ignore, items)
}

// DecTAIList decodes the paging TAIList.
func DecTAIList(b []byte) ([]ident.TAI, error) {
	ies, err := DecContainerList(b)
	if err != nil {
		return nil, err
	}
	var out []ident.TAI
	for _, ie := range ies {
		r := aper.NewReader(ie.Value)
		var e errs
		ext, opt := e.bit(r), e.bit(r)
		t := e.tai(r)
		e.tail(r, opt, ext)
		if e.err != nil {
			return nil, e.err
		}
		out = append(out, t)
	}
	return out, nil
}

// EncSecurityContext encodes SecurityContext {NCC, NH}.
func EncSecurityContext(ncc uint8, nh []byte) []byte {
	return enc(func(w *aper.Writer) {
		w.PutBit(false)
		w.PutBit(false)
		w.PutConstrained(int64(ncc&7), 0, 7)
		w.PutBitString(nh, 256, 256, 256, false)
	})
}

// DecSecurityContext decodes SecurityContext.
func DecSecurityContext(b []byte) (ncc uint8, nh []byte, err error) {
	r := aper.NewReader(b)
	var e errs
	ext, opt := e.bit(r), e.bit(r)
	ncc = uint8(e.num(r, 0, 7))
	nh, _ = e.bits(r, 256, 256, false)
	e.tail(r, opt, ext)
	return ncc, nh, e.err
}

// EncHandoverType encodes HandoverType (0 = intralte).
func EncHandoverType(v uint8) []byte {
	return enc(func(w *aper.Writer) { w.PutEnumerated(int(v), 5, true) })
}

// DecHandoverType decodes HandoverType.
func DecHandoverType(b []byte) (uint8, error) {
	v, err := aper.NewReader(b).GetEnumerated(5, true)
	return uint8(v), err
}

// TargetENB is TargetID/targeteNB-ID.
type TargetENB struct {
	ENB GlobalENBID
	TAI ident.TAI
}

// EncTargetENB encodes TargetID with a targeteNB-ID.
func EncTargetENB(t TargetENB) []byte {
	return enc(func(w *aper.Writer) {
		w.PutChoice(0, 3, true)
		w.PutBit(false)
		w.PutBit(false)
		putGlobalENBID(w, t.ENB)
		putTAI(w, t.TAI)
	})
}

// DecTargetENB decodes TargetID; only targeteNB-ID is supported.
func DecTargetENB(b []byte) (TargetENB, error) {
	r := aper.NewReader(b)
	idx, isExt, err := r.GetChoice(3, true)
	if err != nil {
		return TargetENB{}, err
	}
	if idx != 0 || isExt {
		return TargetENB{}, fmt.Errorf("s1ap: TargetID alternative %d not supported (inter-RAT)", idx)
	}
	var e errs
	ext, opt := e.bit(r), e.bit(r)
	t := TargetENB{ENB: e.globalENBID(r), TAI: e.tai(r)}
	e.tail(r, opt, ext)
	return t, e.err
}

// EncEnumExt0 encodes a single-value extensible ENUMERATED (CSFallbackIndicator,
// Direct-Forwarding-Path-Availability, ...).
func EncEnumExt0() []byte { return enc(func(w *aper.Writer) { w.PutEnumerated(0, 1, true) }) }

// UEConn is a UE-associatedLogicalS1-ConnectionItem.
type UEConn struct {
	MMEUEID *uint32
	ENBUEID *uint32
}

func encUEConn(c UEConn) []byte {
	return enc(func(w *aper.Writer) {
		w.PutBit(false)
		w.PutBit(c.MMEUEID != nil)
		w.PutBit(c.ENBUEID != nil)
		w.PutBit(false)
		if c.MMEUEID != nil {
			w.PutConstrained(int64(*c.MMEUEID), 0, 0xffffffff)
		}
		if c.ENBUEID != nil {
			w.PutConstrained(int64(*c.ENBUEID), 0, 0xffffff)
		}
	})
}

func decUEConn(b []byte) (UEConn, error) {
	r := aper.NewReader(b)
	var e errs
	ext, hm, he, hx := e.bit(r), e.bit(r), e.bit(r), e.bit(r)
	var c UEConn
	if hm {
		v := uint32(e.num(r, 0, 0xffffffff))
		c.MMEUEID = &v
	}
	if he {
		v := uint32(e.num(r, 0, 0xffffff))
		c.ENBUEID = &v
	}
	e.tail(r, hx, ext)
	return c, e.err
}

// EncResetType encodes ResetType (all if conns is empty).
func EncResetType(conns []UEConn) []byte {
	return enc(func(w *aper.Writer) {
		if len(conns) == 0 {
			w.PutChoice(0, 2, true)
			w.PutEnumerated(0, 1, true)
			return
		}
		w.PutChoice(1, 2, true)
		w.PutSize(len(conns), 1, 256, false)
		for _, c := range conns {
			w.PutConstrained(int64(IDUEassociatedLogicalS1ConnectionItem), 0, 65535)
			w.PutConstrained(int64(Reject), 0, 2)
			w.PutOpenType(encUEConn(c))
		}
	})
}

// DecResetType decodes ResetType; all=true means the whole S1 interface.
func DecResetType(b []byte) (all bool, conns []UEConn, err error) {
	r := aper.NewReader(b)
	idx, isExt, err := r.GetChoice(2, true)
	if err != nil || isExt {
		return false, nil, errors.Join(err, ErrUnsupported)
	}
	if idx == 0 {
		return true, nil, nil
	}
	var e errs
	n := e.num(r, 1, 256)
	for i := int64(0); i < n && e.err == nil; i++ {
		e.num(r, 0, 65535)
		e.num(r, 0, 2)
		if e.err != nil {
			break
		}
		v, err := r.GetOpenType()
		if err != nil {
			return false, nil, err
		}
		c, err := decUEConn(v)
		if err != nil {
			return false, nil, err
		}
		conns = append(conns, c)
	}
	return false, conns, e.err
}

// EncUEConnListResAck encodes UE-associatedLogicalS1-ConnectionListResAck.
func EncUEConnListResAck(conns []UEConn) []byte {
	items := make([][]byte, len(conns))
	for i, c := range conns {
		items[i] = encUEConn(c)
	}
	return EncContainerList(IDUEassociatedLogicalS1ConnectionItem, Ignore, items)
}

// EncOverloadResponse encodes OverloadResponse with an OverloadAction.
func EncOverloadResponse(action uint8) []byte {
	return enc(func(w *aper.Writer) {
		w.PutChoice(0, 1, true)
		w.PutEnumerated(int(action), 3, true)
	})
}

// EncHandoverRestrictionList encodes a HandoverRestrictionList with the
// serving PLMN and optional equivalent PLMNs.
func EncHandoverRestrictionList(serving ident.PLMN, equivalent []ident.PLMN) []byte {
	if len(equivalent) > 15 {
		equivalent = equivalent[:15]
	}
	return enc(func(w *aper.Writer) {
		w.PutBit(false)
		w.PutBit(len(equivalent) > 0)
		w.PutBit(false)
		w.PutBit(false)
		w.PutBit(false)
		w.PutBit(false)
		putPLMN(w, serving)
		if len(equivalent) > 0 {
			w.PutSize(len(equivalent), 1, 15, false)
			for _, p := range equivalent {
				putPLMN(w, p)
			}
		}
	})
}

// EncLAI encodes LAI.
func EncLAI(p ident.PLMN, lac uint16) []byte {
	return enc(func(w *aper.Writer) {
		w.PutBit(false)
		w.PutBit(false)
		putPLMN(w, p)
		w.PutOctetString([]byte{byte(lac >> 8), byte(lac)}, 2, 2, false)
	})
}

// EncGUMMEIList encodes GUMMEIList.
func EncGUMMEIList(gs []ident.GUMMEI) []byte {
	if len(gs) == 0 {
		return nil
	}
	return enc(func(w *aper.Writer) {
		w.PutSize(len(gs), 1, 256, false)
		for _, g := range gs {
			putGUMMEI(w, g)
		}
	})
}
