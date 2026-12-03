package s1ap

// Public Warning System procedures (TS 36.413 8.12): Write-Replace Warning
// and Kill towards eNBs.

import (
	"fmt"

	"lodestarnetworks.co.uk/mme/internal/aper"
	"lodestarnetworks.co.uk/mme/internal/ident"
)

// PWS IE identifiers.
const (
	IDMessageIdentifier                 uint16 = 111
	IDSerialNumber                      uint16 = 112
	IDWarningAreaList                   uint16 = 113
	IDRepetitionPeriod                  uint16 = 114
	IDNumberofBroadcastRequest          uint16 = 115
	IDWarningType                       uint16 = 116
	IDWarningSecurityInfo               uint16 = 117
	IDDataCodingScheme                  uint16 = 118
	IDWarningMessageContents            uint16 = 119
	IDBroadcastCompletedAreaList        uint16 = 120
	IDBroadcastCancelledAreaList        uint16 = 141
	IDConcurrentWarningMessageIndicator uint16 = 142
	IDExtendedRepetitionPeriod          uint16 = 144
	IDKillAllWarningMessages            uint16 = 191
)

// Warning is a warning broadcast for eNBs.
type Warning struct {
	MessageID, SerialNumber uint16
	AreaRaw                 []byte      // an encoded WarningAreaList (from a CBC), or
	TAIs                    []ident.TAI // tracking areas; neither means every cell
	Repetition              uint32      // seconds between broadcasts
	Broadcasts              uint16      // 0 with a repetition period: until killed
	WarningType             []byte      // ETWS primary notification
	DCS                     uint8
	Content                 []byte
	Concurrent              bool // CMAS: broadcast alongside other warnings
}

// EncBit16 encodes a BIT STRING (SIZE(16)) such as a message identifier.
func EncBit16(v uint16) []byte {
	return enc(func(w *aper.Writer) { w.PutBitString([]byte{byte(v >> 8), byte(v)}, 16, 16, 16, false) })
}

// DecBit16 decodes a BIT STRING (SIZE(16)).
func DecBit16(b []byte) (uint16, error) {
	v, n, err := aper.NewReader(b).GetBitString(16, 16, false)
	if err != nil || n != 16 || len(v) < 2 {
		return 0, fmt.Errorf("s1ap: bad 16-bit string")
	}
	return uint16(v[0])<<8 | uint16(v[1]), nil
}

// EncWarningAreaTAIs encodes WarningAreaList as trackingAreaListforWarning.
func EncWarningAreaTAIs(tais []ident.TAI) []byte {
	return enc(func(w *aper.Writer) {
		w.PutChoice(1, 3, true)
		w.PutSize(len(tais), 1, 65535, false)
		for _, t := range tais {
			putTAI(w, t)
		}
	})
}

func encEnumTrue() []byte { return enc(func(w *aper.Writer) { w.PutEnumerated(0, 1, false) }) }

// WriteReplaceWarningRequest builds a WRITE-REPLACE WARNING REQUEST.
func WriteReplaceWarningRequest(wn Warning) *PDU {
	p := New(Initiating, ProcWriteReplaceWarning, Reject).
		Add(IDMessageIdentifier, Reject, EncBit16(wn.MessageID)).
		Add(IDSerialNumber, Reject, EncBit16(wn.SerialNumber))
	switch {
	case wn.AreaRaw != nil:
		p.Add(IDWarningAreaList, Ignore, wn.AreaRaw)
	case len(wn.TAIs) > 0:
		p.Add(IDWarningAreaList, Ignore, EncWarningAreaTAIs(wn.TAIs))
	}
	if wn.Repetition <= 4095 {
		p.Add(IDRepetitionPeriod, Reject, enc(func(w *aper.Writer) { w.PutConstrained(int64(wn.Repetition), 0, 4095) }))
	} else {
		p.Add(IDRepetitionPeriod, Reject, enc(func(w *aper.Writer) { w.PutConstrained(4095, 0, 4095) }))
		p.Add(IDExtendedRepetitionPeriod, Reject, enc(func(w *aper.Writer) {
			w.PutConstrained(int64(min(wn.Repetition, 131071)), 4096, 131071)
		}))
	}
	p.Add(IDNumberofBroadcastRequest, Reject, enc(func(w *aper.Writer) { w.PutConstrained(int64(wn.Broadcasts), 0, 65535) }))
	if len(wn.WarningType) == 2 {
		p.Add(IDWarningType, Ignore, enc(func(w *aper.Writer) { w.PutOctetString(wn.WarningType, 2, 2, false) }))
	}
	if len(wn.Content) > 0 {
		p.Add(IDDataCodingScheme, Ignore, enc(func(w *aper.Writer) { w.PutBitString([]byte{wn.DCS}, 8, 8, 8, false) }))
		p.Add(IDWarningMessageContents, Ignore, enc(func(w *aper.Writer) { w.PutOctetString(wn.Content, 1, 9600, false) }))
	}
	if wn.Concurrent {
		p.Add(IDConcurrentWarningMessageIndicator, Reject, encEnumTrue())
	}
	return p
}

// WriteReplaceWarningResponse builds the eNB's response (simulator).
func WriteReplaceWarningResponse(msgID, serial uint16) *PDU {
	return New(Successful, ProcWriteReplaceWarning, Reject).
		Add(IDMessageIdentifier, Reject, EncBit16(msgID)).Add(IDSerialNumber, Reject, EncBit16(serial))
}

// KillRequest builds a KILL REQUEST; killAll stops every warning.
func KillRequest(msgID, serial uint16, areaRaw []byte, killAll bool) *PDU {
	p := New(Initiating, ProcKill, Reject).
		Add(IDMessageIdentifier, Reject, EncBit16(msgID)).
		Add(IDSerialNumber, Reject, EncBit16(serial))
	if areaRaw != nil {
		p.Add(IDWarningAreaList, Ignore, areaRaw)
	}
	if killAll {
		p.Add(IDKillAllWarningMessages, Reject, encEnumTrue())
	}
	return p
}

// KillResponse builds the eNB's KILL RESPONSE (simulator).
func KillResponse(msgID, serial uint16) *PDU {
	return New(Successful, ProcKill, Reject).
		Add(IDMessageIdentifier, Reject, EncBit16(msgID)).Add(IDSerialNumber, Reject, EncBit16(serial))
}

// PutTAI writes an S1AP/SBc-AP TAI.
func PutTAI(w *aper.Writer, t ident.TAI) { putTAI(w, t) }

// GetTAI reads an S1AP/SBc-AP TAI.
func GetTAI(r *aper.Reader) (ident.TAI, error) {
	var e errs
	t := e.tai(r)
	return t, e.err
}
