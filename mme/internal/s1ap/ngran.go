package s1ap

import (
	"encoding/binary"
	"fmt"

	"lodestarnetworks.co.uk/mme/internal/aper"
	"lodestarnetworks.co.uk/mme/internal/ident"
)

// TargetNGRAN is TargetID/targetgNgRanNode-ID: the NG-RAN node of an EPS to
// 5GS handover (TS 36.413 9.2.1.6, Rel-15).
type TargetNGRAN struct {
	PLMN    ident.PLMN   // PLMN of the global gNB ID
	GNBID   uint32       // gNB ID (GNBBits long)
	GNBBits int          // 22..32
	NgENB   *GlobalENBID // set for an ng-eNB target instead of a gNB
	TAIPLMN ident.PLMN   // selected 5GS TAI
	TAC     uint32       // 24-bit 5GS TAC
}

// EncTargetNGRAN encodes TargetID with the targetgNgRanNode-ID extension.
func EncTargetNGRAN(t TargetNGRAN) []byte {
	inner := enc(func(w *aper.Writer) {
		w.PutBit(false) // extension
		w.PutBit(false) // iE-Extensions
		if t.NgENB != nil {
			w.PutChoice(1, 2, true)
			w.PutBit(false)
			w.PutBit(false)
			putGlobalENBID(w, *t.NgENB)
		} else {
			w.PutChoice(0, 2, true)
			w.PutBit(false) // GNB: extension, iE-Extensions
			w.PutBit(false)
			w.PutBit(false) // Global-GNB-ID: extension, iE-Extensions
			w.PutBit(false)
			putPLMN(w, t.PLMN)
			w.PutChoice(0, 1, true)
			n := min(max(t.GNBBits, 22), 32)
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], t.GNBID<<uint(32-n))
			w.PutBitString(b[:(n+7)/8], n, 22, 32, false)
		}
		w.PutBit(false) // FiveGSTAI: extension, iE-Extensions
		w.PutBit(false)
		putPLMN(w, t.TAIPLMN)
		w.PutOctetString([]byte{byte(t.TAC >> 16), byte(t.TAC >> 8), byte(t.TAC)}, 3, 3, false)
	})
	return enc(func(w *aper.Writer) {
		w.PutChoice(3, 3, true)
		w.PutOpenType(inner)
	})
}

// DecTargetID decodes a TargetID holding either a target eNB or an NG-RAN
// node (exactly one result is non-nil on success).
func DecTargetID(b []byte) (*TargetENB, *TargetNGRAN, error) {
	r := aper.NewReader(b)
	idx, isExt, err := r.GetChoice(3, true)
	if err != nil {
		return nil, nil, err
	}
	switch {
	case !isExt && idx == 0:
		t, err := DecTargetENB(b)
		return &t, nil, err
	case isExt && idx == 3:
		ot, err := r.GetOpenType()
		if err != nil {
			return nil, nil, err
		}
		t, err := decTargetNGRAN(ot)
		return nil, t, err
	}
	return nil, nil, fmt.Errorf("s1ap: TargetID alternative %d not supported (UTRAN/GERAN)", idx)
}

func decTargetNGRAN(b []byte) (*TargetNGRAN, error) {
	r := aper.NewReader(b)
	var e errs
	ext, opt := e.bit(r), e.bit(r)
	t := &TargetNGRAN{}
	if e.err != nil {
		return nil, e.err
	}
	alt, altExt, err := r.GetChoice(2, true)
	if err != nil {
		return nil, err
	}
	switch {
	case altExt:
		return nil, fmt.Errorf("s1ap: unknown Global-RAN-NODE-ID alternative %d", alt)
	case alt == 1:
		gext, gopt := e.bit(r), e.bit(r)
		g := e.globalENBID(r)
		e.tail(r, gopt, gext)
		t.NgENB, t.PLMN = &g, g.PLMN
	default:
		gext, gopt := e.bit(r), e.bit(r)
		iext, iopt := e.bit(r), e.bit(r)
		t.PLMN = e.plmn(r)
		if e.err != nil {
			return nil, e.err
		}
		if _, isExt, err := r.GetChoice(1, true); err != nil || isExt {
			return nil, fmt.Errorf("s1ap: unsupported GNB-Identity")
		}
		bits, n, err := r.GetBitString(22, 32, false)
		if err != nil {
			return nil, err
		}
		var v [4]byte
		copy(v[:], bits)
		t.GNBID, t.GNBBits = binary.BigEndian.Uint32(v[:])>>uint(32-n), n
		e.tail(r, iopt, iext)
		e.tail(r, gopt, gext)
	}
	text, topt := e.bit(r), e.bit(r)
	t.TAIPLMN = e.plmn(r)
	if tac := e.octets(r, 3, 3, false); len(tac) == 3 {
		t.TAC = uint32(tac[0])<<16 | uint32(tac[1])<<8 | uint32(tac[2])
	}
	e.tail(r, topt, text)
	e.tail(r, opt, ext)
	return t, e.err
}
