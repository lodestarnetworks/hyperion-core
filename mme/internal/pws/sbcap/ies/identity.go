// SPDX-License-Identifier: Apache-2.0
// Adapted from VectorCore MME internal/s1ap/ies/common.go. See third_party/vectorcore.
package ies

import (
	"fmt"
	"lodestarnetworks.co.uk/mme/internal/pws/sbcap/aper"
)

func EncodePLMN(mcc, mnc string) ([]byte, error) {
	if len(mcc) != 3 {
		return nil, fmt.Errorf("ies: MCC must be 3 digits")
	}
	if len(mnc) != 2 && len(mnc) != 3 {
		return nil, fmt.Errorf("ies: MNC must be 2 or 3 digits")
	}
	d := func(s string, i int) byte { return s[i] - '0' }
	plmn := make([]byte, 3)
	plmn[0] = d(mcc, 1)<<4 | d(mcc, 0)
	if len(mnc) == 2 {
		plmn[1] = 0xF0 | d(mcc, 2)
		plmn[2] = d(mnc, 1)<<4 | d(mnc, 0)
	} else {
		plmn[1] = d(mnc, 0)<<4 | d(mcc, 2)
		plmn[2] = d(mnc, 2)<<4 | d(mnc, 1)
	}
	// Encoded as OCTET STRING of exactly 3 bytes (fixed-length, no length determinant)
	return plmn, nil
}

func DecodePLMN(data []byte) (mcc, mnc string, err error) {
	if len(data) < 3 {
		return "", "", fmt.Errorf("ies: PLMN too short: %d bytes", len(data))
	}
	d1 := data[0] & 0x0F
	d2 := (data[0] >> 4) & 0x0F
	d3 := data[1] & 0x0F
	d4 := (data[1] >> 4) & 0x0F
	d5 := data[2] & 0x0F
	d6 := (data[2] >> 4) & 0x0F
	valid := func(d byte) bool { return d <= 9 }
	if !valid(d1) || !valid(d2) || !valid(d3) || !valid(d5) || !valid(d6) || (d4 != 0x0f && !valid(d4)) {
		return "", "", fmt.Errorf("ies: invalid PLMN digit encoding %02x%02x%02x", data[0], data[1], data[2])
	}
	mcc = fmt.Sprintf("%d%d%d", d1, d2, d3)
	if d4 == 0x0F {
		mnc = fmt.Sprintf("%d%d", d5, d6)
	} else {
		mnc = fmt.Sprintf("%d%d%d", d4, d5, d6)
	}
	return
}

type ENBIDType uint8

const (
	ENBIDTypeMacro ENBIDType = 0
	ENBIDTypeHome  ENBIDType = 1
)

type ENBID struct {
	Type  ENBIDType
	Value uint32 // macro: 20 bits, home: 28 bits
}

type GlobalENBID struct {
	MCC     string
	MNC     string
	PLMNRaw [3]byte
	ENB     ENBID
}

func DecodeGlobalENBID(data []byte) (GlobalENBID, error) {
	if len(data) < 5 {
		return GlobalENBID{}, fmt.Errorf("ies: GlobalENBID too short: %d bytes", len(data))
	}

	seq := aper.NewBitReader(data)
	extBit, err := seq.ReadBit()
	if err != nil {
		return GlobalENBID{}, err
	}
	if extBit == 1 {
		return GlobalENBID{}, fmt.Errorf("ies: GlobalENBID extension not supported")
	}
	if _, err := seq.ReadBit(); err != nil { // iE-Extensions absent/present
		return GlobalENBID{}, err
	}
	seq.AlignToByte()
	body, err := seq.ReadOctets(seq.Remaining() / 8)
	if err != nil {
		return GlobalENBID{}, err
	}
	if len(body) < 4 {
		return GlobalENBID{}, fmt.Errorf("ies: GlobalENBID body too short: %d bytes", len(body))
	}

	mcc, mnc, err := DecodePLMN(body[:3])
	if err != nil {
		return GlobalENBID{}, err
	}
	var plmnRaw [3]byte
	copy(plmnRaw[:], body[:3])

	// CHOICE: extension bit + 1-bit index (0=macro, 1=home), then BIT STRING
	r := aper.NewBitReader(body[3:])
	choiceExtBit, _ := r.ReadBit()
	if choiceExtBit == 1 {
		return GlobalENBID{}, fmt.Errorf("ies: GlobalENBID extension not supported")
	}
	choiceIdx, _ := r.ReadBit()

	var enbID ENBID
	if choiceIdx == 0 {
		// Macro ENB ID: BIT STRING (SIZE (20))
		bs, err := aper.DecodeBitString(r, 20, 20)
		if err != nil {
			return GlobalENBID{}, fmt.Errorf("ies: macro ENB ID: %w", err)
		}
		enbID = ENBID{Type: ENBIDTypeMacro, Value: uint32(bs.Bytes[0])<<12 | uint32(bs.Bytes[1])<<4 | uint32(bs.Bytes[2]>>4)}
	} else {
		// Home ENB ID: BIT STRING (SIZE (28))
		bs, err := aper.DecodeBitString(r, 28, 28)
		if err != nil {
			return GlobalENBID{}, fmt.Errorf("ies: home ENB ID: %w", err)
		}
		enbID = ENBID{Type: ENBIDTypeHome,
			Value: uint32(bs.Bytes[0])<<20 | uint32(bs.Bytes[1])<<12 | uint32(bs.Bytes[2])<<4 | uint32(bs.Bytes[3]>>4)}
	}

	return GlobalENBID{MCC: mcc, MNC: mnc, PLMNRaw: plmnRaw, ENB: enbID}, nil
}

func EncodeGlobalENBID(g GlobalENBID) ([]byte, error) {
	plmn, err := EncodePLMN(g.MCC, g.MNC)
	if err != nil {
		return nil, err
	}
	w := aper.NewBitWriter()
	w.WriteBit(0) // Global-ENB-ID SEQUENCE extension = 0
	w.WriteBit(0) // iE-Extensions absent
	w.AlignToByte()
	w.WriteOctets(plmn)
	w.WriteBit(0) // eNB-ID CHOICE extension = 0
	if g.ENB.Type == ENBIDTypeMacro {
		w.WriteBit(0) // choice = 0 (macro, 20 bits)
		_ = aper.EncodeBitString(w, aper.BitString{
			Bytes:   []byte{byte(g.ENB.Value >> 12), byte(g.ENB.Value >> 4), byte(g.ENB.Value << 4)},
			NumBits: 20,
		}, 20, 20)
	} else {
		w.WriteBit(1) // choice = 1 (home, 28 bits)
		_ = aper.EncodeBitString(w, aper.BitString{
			Bytes:   []byte{byte(g.ENB.Value >> 20), byte(g.ENB.Value >> 12), byte(g.ENB.Value >> 4), byte(g.ENB.Value << 4)},
			NumBits: 28,
		}, 28, 28)
	}
	return w.Bytes(), nil
}
