package main

import (
	"encoding/binary"

	"lodestarnetworks.co.uk/mme/internal/aper"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
)

// Minimal but valid transparent containers, so captures of simulated
// handovers decode cleanly in Wireshark. The MME forwards them opaquely.

// rrcFuture is an RRC HandoverPreparationInformation / HandoverCommand whose
// criticalExtensions select criticalExtensionsFuture (UPER: one '1' bit).
var rrcFuture = []byte{0x80}

func putECGI(w *aper.Writer, c ident.ECGI) {
	w.PutBit(false)
	w.PutBit(false)
	w.PutOctetString(c.PLMN[:], 3, 3, false)
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], c.ECI<<4)
	w.PutBitString(b[:], 28, 28, 28, false)
}

// sourceToTargetContainer encodes SourceeNB-ToTargeteNB-TransparentContainer.
func sourceToTargetContainer(src, dst *enbSim) []byte {
	var w aper.Writer
	w.PutBit(false)                           // extension
	w.PutBit(false)                           // e-RABInformationList
	w.PutBit(false)                           // subscriberProfileIDforRFP
	w.PutBit(false)                           // iE-Extensions
	w.PutOctetString(rrcFuture, 0, -1, false) // rRC-Container
	putECGI(&w, dst.ecgi)                     // targetCell-ID
	w.PutSize(1, 1, 16, false)                // UE-HistoryInformation: one cell
	w.PutChoice(0, 3, true)                   // e-UTRAN-Cell
	w.PutBit(false)                           // LastVisitedEUTRANCellInformation: extension
	w.PutBit(false)                           // iE-Extensions
	putECGI(&w, src.ecgi)                     // global-Cell-ID
	w.PutBit(false)                           // CellType: extension
	w.PutBit(false)                           // iE-Extensions
	w.PutEnumerated(1, 4, true)               // cell-Size small
	w.PutConstrained(42, 0, 4095)             // time-UE-StayedInCell
	return w.Finish()
}

// targetToSourceContainer encodes TargeteNB-ToSourceeNB-TransparentContainer.
func targetToSourceContainer() []byte {
	var w aper.Writer
	w.PutBit(false)
	w.PutBit(false)
	w.PutOctetString(rrcFuture, 0, -1, false)
	return w.Finish()
}

// statusTransferContainer encodes ENB-StatusTransfer-TransparentContainer
// with PDCP COUNT values for each E-RAB.
func statusTransferContainer(erabs []s1ap.ERAB) []byte {
	items := make([][]byte, 0, len(erabs))
	for i, r := range erabs {
		var it aper.Writer
		it.PutBit(false) // extension
		it.PutBit(false) // receiveStatusofULPDCPSDUs
		it.PutBit(false) // iE-Extensions
		it.PutBit(false) // E-RAB-ID extension
		it.PutConstrained(int64(r.ID), 0, 15)
		for _, cnt := range [][2]int64{{int64(100 + i), 7}, {int64(200 + i), 9}} { // UL, DL COUNT
			it.PutBit(false)
			it.PutBit(false)
			it.PutConstrained(cnt[0], 0, 4095)
			it.PutConstrained(cnt[1], 0, 1048575)
		}
		items = append(items, it.Finish())
	}
	var w aper.Writer
	w.PutBit(false)
	w.PutBit(false)
	w.PutSize(len(items), 1, 256, false)
	for _, it := range items {
		w.PutConstrained(89, 0, 65535) // id-Bearers-SubjectToStatusTransfer-Item
		w.PutConstrained(int64(s1ap.Ignore), 0, 2)
		w.PutOpenType(it)
	}
	return w.Finish()
}

// lastVisitedEUTRANCell encodes S1AP LastVisitedEUTRANCellInformation.
func lastVisitedEUTRANCell(src *enbSim) []byte {
	var w aper.Writer
	w.PutBit(false)
	w.PutBit(false)
	putECGI(&w, src.ecgi)
	w.PutBit(false)
	w.PutBit(false)
	w.PutEnumerated(1, 4, true)
	w.PutConstrained(42, 0, 4095)
	return w.Finish()
}

// sourceToNGRANContainer encodes the NGAP SourceNGRANNode-ToTargetNGRANNode-
// TransparentContainer an eNB sends for an EPS to 5GS handover.
func sourceToNGRANContainer(src *enbSim, plmn ident.PLMN, nrCell uint64) []byte {
	var w aper.Writer
	w.PutBit(false)                           // extension
	w.PutBit(false)                           // pDUSessionResourceInformationList
	w.PutBit(false)                           // e-RABInformationList
	w.PutBit(false)                           // indexToRFSP
	w.PutBit(false)                           // iE-Extensions
	w.PutOctetString(rrcFuture, 0, -1, false) // rRCContainer
	w.PutChoice(0, 3, false)                  // targetCell-ID: nR-CGI
	w.PutBit(false)
	w.PutBit(false)
	w.PutOctetString(plmn[:], 3, 3, false)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], nrCell<<28)
	w.PutBitString(b[:5], 36, 36, 36, false)
	w.PutSize(1, 1, 16, false) // UEHistoryInformation: one cell
	w.PutBit(false)
	w.PutBit(false)
	w.PutChoice(1, 5, false) // lastVisitedCellInformation: eUTRANCell
	w.PutOctetString(lastVisitedEUTRANCell(src), 0, -1, false)
	return w.Finish()
}
