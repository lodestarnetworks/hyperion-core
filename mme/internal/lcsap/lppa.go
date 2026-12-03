package lcsap

// LPPa (3GPP TS 36.455): the protocol between an E-SMLC and an eNodeB. The
// MME only relays LPPa PDUs (S1AP UE-associated LPPa transport on one side,
// LCS-AP connection oriented information on the other); these encoders
// serve simulators and tests.

import (
	"lodestarnetworks.co.uk/mme/internal/aper"
	"lodestarnetworks.co.uk/mme/internal/ident"
)

// LPPa procedure codes and IE identifiers used for enhanced cell ID.
const (
	LPPaProcECIDInitiation      uint8  = 2
	LPPaIDESMLCUEMeasurementID  uint16 = 2
	LPPaIDReportCharacteristics uint16 = 3
	LPPaIDMeasurementQuantities uint16 = 5
	LPPaIDENBUEMeasurementID    uint16 = 6
	LPPaIDECIDMeasurementResult uint16 = 7
	LPPaIDMeasQuantitiesItem    uint16 = 11
)

// LPPaPDU is an LPPa PDU.
type LPPaPDU struct {
	Type          uint8
	Code          uint8
	Crit          uint8
	TransactionID uint16
	IEs           []IE
}

// Encode serialises the PDU.
func (p *LPPaPDU) Encode() []byte {
	var body aper.Writer
	body.PutBit(false) // extension marker
	body.PutConstrained(int64(len(p.IEs)), 0, 65535)
	for _, ie := range p.IEs {
		body.PutConstrained(int64(ie.ID), 0, 65535)
		body.PutConstrained(int64(ie.Crit), 0, 2)
		body.PutOpenType(ie.Value)
	}
	var w aper.Writer
	w.PutChoice(int(p.Type), 3, true)
	w.PutConstrained(int64(p.Code), 0, 255)
	w.PutConstrained(int64(p.Crit), 0, 2)
	w.PutConstrained(int64(p.TransactionID), 0, 32767)
	w.PutOpenType(body.Finish())
	return w.Finish()
}

// DecodeLPPa parses an LPPa PDU.
func DecodeLPPa(b []byte) (*LPPaPDU, error) {
	r := aper.NewReader(b)
	idx, ext, err := r.GetChoice(3, true)
	if err != nil || ext {
		return nil, ErrMalformed
	}
	code, err := r.GetConstrained(0, 255)
	if err != nil {
		return nil, err
	}
	crit, err := r.GetConstrained(0, 2)
	if err != nil {
		return nil, err
	}
	tid, err := r.GetConstrained(0, 32767)
	if err != nil {
		return nil, err
	}
	val, err := r.GetOpenType()
	if err != nil {
		return nil, err
	}
	p := &LPPaPDU{Type: uint8(idx), Code: uint8(code), Crit: uint8(crit), TransactionID: uint16(tid)}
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
			return nil, err
		}
		c, err := vr.GetConstrained(0, 2)
		if err != nil {
			return nil, err
		}
		v, err := vr.GetOpenType()
		if err != nil {
			return nil, err
		}
		p.IEs = append(p.IEs, IE{ID: uint16(id), Crit: uint8(c), Value: v})
	}
	return p, nil
}

func encMeasurementID(id int) []byte {
	return enc(func(w *aper.Writer) {
		w.PutBit(false)
		w.PutConstrained(int64(id), 1, 15)
	})
}

// ECIDMeasurementInitiationRequest asks the serving eNodeB for an
// on-demand enhanced cell ID measurement (cell ID and timing advance).
func ECIDMeasurementInitiationRequest(tid uint16, measID int) []byte {
	quantities := enc(func(w *aper.Writer) {
		items := []int{0, 2} // cell-ID, timingAdvanceType1
		w.PutConstrained(int64(len(items)), 1, 63)
		for _, q := range items {
			w.PutConstrained(int64(LPPaIDMeasQuantitiesItem), 0, 65535)
			w.PutConstrained(int64(Reject), 0, 2)
			w.PutOpenType(enc(func(iw *aper.Writer) {
				iw.PutBit(false) // extension marker
				iw.PutBit(false) // iE-Extensions absent
				iw.PutEnumerated(q, 6, true)
			}))
		}
	})
	p := &LPPaPDU{Type: Initiating, Code: LPPaProcECIDInitiation, Crit: Reject, TransactionID: tid}
	p.IEs = []IE{
		{ID: LPPaIDESMLCUEMeasurementID, Crit: Reject, Value: encMeasurementID(measID)},
		{ID: LPPaIDReportCharacteristics, Crit: Reject, Value: enc(func(w *aper.Writer) { w.PutEnumerated(0, 2, true) })},
		{ID: LPPaIDMeasurementQuantities, Crit: Reject, Value: quantities},
	}
	return p.Encode()
}

// ECIDMeasurementInitiationResponse reports the serving cell (eNodeB side).
func ECIDMeasurementInitiationResponse(tid uint16, smlcID, enbID int, cell ident.ECGI, tac uint16) []byte {
	result := enc(func(w *aper.Writer) {
		w.PutBit(false) // extension marker
		w.PutBits(0, 2) // e-UTRANAccessPointPosition, measuredResults absent
		putECGI(w, cell)
		w.PutOctetString([]byte{byte(tac >> 8), byte(tac)}, 2, 2, false)
	})
	p := &LPPaPDU{Type: Successful, Code: LPPaProcECIDInitiation, Crit: Reject, TransactionID: tid}
	p.IEs = []IE{
		{ID: LPPaIDESMLCUEMeasurementID, Crit: Reject, Value: encMeasurementID(smlcID)},
		{ID: LPPaIDENBUEMeasurementID, Crit: Reject, Value: encMeasurementID(enbID)},
		{ID: LPPaIDECIDMeasurementResult, Crit: Ignore, Value: result},
	}
	return p.Encode()
}

// ECIDServingCell extracts the serving cell from an E-CID measurement
// initiation response.
func ECIDServingCell(p *LPPaPDU) (ident.ECGI, bool) {
	for _, ie := range p.IEs {
		if ie.ID != LPPaIDECIDMeasurementResult {
			continue
		}
		r := aper.NewReader(ie.Value)
		if _, err := r.GetBit(); err != nil {
			return ident.ECGI{}, false
		}
		if _, err := r.GetBits(2); err != nil {
			return ident.ECGI{}, false
		}
		c, err := getECGI(r)
		return c, err == nil
	}
	return ident.ECGI{}, false
}
