package s1ap

// EN-DC (5G NSA, option 3/3a/3x) procedures and IEs (TS 36.413 Rel-15):
// E-RAB modification when bearers move to the NR secondary node, secondary
// RAT usage reporting, NR restriction and extended (>10 Gbit/s) bit rates.

import (
	"encoding/binary"
	"fmt"

	"lodestarnetworks.co.uk/mme/internal/aper"
)

// IE identifiers used for EN-DC.
const (
	IDERABToBeModifiedListBearerModInd    uint16 = 199
	IDERABToBeModifiedItemBearerModInd    uint16 = 200
	IDERABNotToBeModifiedListBearerModInd uint16 = 201
	IDERABNotToBeModifiedItemBearerModInd uint16 = 202
	IDERABModifyListBearerModConf         uint16 = 203
	IDERABModifyItemBearerModConf         uint16 = 204
	IDERABFailedToModifyListBearerModConf uint16 = 205
	IDExtendedUEAMBRDL                    uint16 = 259
	IDExtendedUEAMBRUL                    uint16 = 260
	IDNRRestrictionInEPSAsSecondaryRAT    uint16 = 261
	IDSecondaryRATDataUsageReportList     uint16 = 264
	IDSecondaryRATDataUsageReportItem     uint16 = 265
	IDERABUsageReportItem                 uint16 = 267
)

// ERABModificationIndication builds an E-RAB MODIFICATION INDICATION (the
// eNB reports new downlink endpoints, e.g. at the NR secondary node).
func ERABModificationIndication(mme, enb uint32, modify, keep []ERAB) *PDU {
	p := New(Initiating, ProcERABModificationIndication, Reject).
		Add(IDMMEUES1APID, Reject, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Reject, EncENBUEID(enb)).
		Add(IDERABToBeModifiedListBearerModInd, Reject, EncERABList(IDERABToBeModifiedItemBearerModInd, Reject, KindSetupRes, modify))
	if len(keep) > 0 {
		p.Add(IDERABNotToBeModifiedListBearerModInd, Reject, EncERABList(IDERABNotToBeModifiedItemBearerModInd, Reject, KindSetupRes, keep))
	}
	return p
}

// ERABModificationConfirm builds an E-RAB MODIFICATION CONFIRM.
func ERABModificationConfirm(mme, enb uint32, modified, failed []ERAB) *PDU {
	p := New(Successful, ProcERABModificationIndication, Reject).
		Add(IDMMEUES1APID, Ignore, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Ignore, EncENBUEID(enb))
	if len(modified) > 0 {
		p.Add(IDERABModifyListBearerModConf, Ignore, EncERABList(IDERABModifyItemBearerModConf, Ignore, KindIDOnly, modified))
	}
	if len(failed) > 0 {
		p.Add(IDERABFailedToModifyListBearerModConf, Ignore, EncERABList(IDERABItem, Ignore, KindWithCause, failed))
	}
	return p
}

// RATUsagePeriod is an E-RABUsageReportItem: data volume in one period
// (timestamps are the 32 most significant bits of NTP time, as in S1AP).
type RATUsagePeriod struct {
	Start, End uint32
	UL, DL     uint64
}

// RATUsage is a SecondaryRATDataUsageReportItem for one E-RAB.
type RATUsage struct {
	ERABID     uint8
	Unlicensed bool // secondaryRATType unlicensed (else NR)
	Periods    []RATUsagePeriod
}

func putContainers(w *aper.Writer, ub int, id uint16, crit Criticality, items [][]byte) {
	w.PutSize(len(items), 1, ub, false)
	for _, it := range items {
		w.PutConstrained(int64(id), 0, 65535)
		w.PutConstrained(int64(crit), 0, 2)
		w.PutOpenType(it)
	}
}

func getContainers(r *aper.Reader, ub int) ([][]byte, error) {
	n, _, err := r.GetSize(1, ub, false)
	if err != nil {
		return nil, err
	}
	out := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		if _, err := r.GetConstrained(0, 65535); err != nil {
			return nil, err
		}
		if _, err := r.GetConstrained(0, 2); err != nil {
			return nil, err
		}
		v, err := r.GetOpenType()
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// EncSecondaryRATUsage encodes a SecondaryRATDataUsageReportList.
func EncSecondaryRATUsage(list []RATUsage) []byte {
	return enc(func(w *aper.Writer) {
		items := make([][]byte, 0, len(list))
		for _, u := range list {
			items = append(items, enc(func(iw *aper.Writer) {
				iw.PutBit(false)
				iw.PutBit(false)
				iw.PutConstrained(int64(u.ERABID), 0, 15)
				t := 0
				if u.Unlicensed {
					t = 1
				}
				iw.PutEnumerated(t, 1, true)
				periods := make([][]byte, 0, len(u.Periods))
				for _, p := range u.Periods {
					periods = append(periods, enc(func(pw *aper.Writer) {
						pw.PutBit(false)
						pw.PutBit(false)
						pw.PutOctetString(binary.BigEndian.AppendUint32(nil, p.Start), 4, 4, false)
						pw.PutOctetString(binary.BigEndian.AppendUint32(nil, p.End), 4, 4, false)
						pw.PutUint64(p.UL)
						pw.PutUint64(p.DL)
					}))
				}
				putContainers(iw, 2, IDERABUsageReportItem, Ignore, periods)
			}))
		}
		putContainers(w, 256, IDSecondaryRATDataUsageReportItem, Ignore, items)
	})
}

// DecSecondaryRATUsage decodes a SecondaryRATDataUsageReportList.
func DecSecondaryRATUsage(b []byte) ([]RATUsage, error) {
	items, err := getContainers(aper.NewReader(b), 256)
	if err != nil {
		return nil, err
	}
	var out []RATUsage
	for _, it := range items {
		r := aper.NewReader(it)
		var e errs
		ext, opt := e.bit(r), e.bit(r)
		u := RATUsage{ERABID: uint8(e.num(r, 0, 15))}
		if e.err != nil {
			return nil, e.err
		}
		t, err := r.GetEnumerated(1, true)
		if err != nil {
			return nil, err
		}
		u.Unlicensed = t == 1
		periods, err := getContainers(r, 2)
		if err != nil {
			return nil, err
		}
		for _, pb := range periods {
			pr := aper.NewReader(pb)
			var pe errs
			pext, popt := pe.bit(pr), pe.bit(pr)
			var p RATUsagePeriod
			if s := pe.octets(pr, 4, 4, false); len(s) == 4 {
				p.Start = binary.BigEndian.Uint32(s)
			}
			if s := pe.octets(pr, 4, 4, false); len(s) == 4 {
				p.End = binary.BigEndian.Uint32(s)
			}
			if pe.err != nil {
				return nil, pe.err
			}
			if p.UL, err = pr.GetUint64(); err != nil {
				return nil, err
			}
			if p.DL, err = pr.GetUint64(); err != nil {
				return nil, err
			}
			pe.tail(pr, popt, pext)
			if pe.err != nil {
				return nil, fmt.Errorf("s1ap: usage report period: %w", pe.err)
			}
			u.Periods = append(u.Periods, p)
		}
		e.tail(r, opt, ext)
		if e.err != nil {
			return nil, e.err
		}
		out = append(out, u)
	}
	return out, nil
}

// SecondaryRATDataUsageReport builds the eNB's SECONDARY RAT DATA USAGE
// REPORT (used by the simulator).
func SecondaryRATDataUsageReport(mme, enb uint32, list []RATUsage) *PDU {
	return New(Initiating, ProcSecondaryRATDataUsageReport, Ignore).
		Add(IDMMEUES1APID, Ignore, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Ignore, EncENBUEID(enb)).
		Add(IDSecondaryRATDataUsageReportList, Ignore, EncSecondaryRATUsage(list))
}

// extendedBitRate encodes ExtendedBitRate (10000000001..4000000000000, ...).
func extendedBitRate(v uint64) []byte {
	return enc(func(w *aper.Writer) {
		w.PutBit(false)
		w.PutConstrained(int64(min(v, 4000000000000)), 10000000001, 4000000000000)
	})
}

// IDPagingEDRXInformation is the Paging-eDRXInformation IE.
const IDPagingEDRXInformation uint16 = 227

// EncPagingEDRX encodes Paging-eDRXInformation from the NAS eDRX value and
// paging time window (TS 36.413 9.2.1.116).
func EncPagingEDRX(cycle, ptw uint8) []byte {
	return enc(func(w *aper.Writer) {
		w.PutBit(false)
		w.PutBit(true)  // pagingTimeWindow present
		w.PutBit(false) // iE-Extensions
		w.PutEnumerated(int(min(cycle, 13)), 14, true)
		w.PutEnumerated(int(ptw&0x0f), 16, true)
	})
}
