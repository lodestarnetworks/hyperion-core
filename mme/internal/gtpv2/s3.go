package gtpv2

// S3 (TS 29.274): GTPv2 between the MME and an S4-SGSN. The context
// transfer messages are those of S10; an SGSN identifies the UE by the
// P-TMSI and routeing area mapped from its GUTI, and receives a UMTS
// security context (CK', IK') mapped from the EPS one (TS 33.401 A.13).

import "encoding/binary"

// S3 IE types and messages.
const (
	IEPTMSI              uint8 = 111
	IEPTMSISignature     uint8 = 112
	IEMMContextUMTSQuad  uint8 = 108 // MM Context (UMTS Key, Quadruplets and Quintuplets)
	SuspendNotification  uint8 = 162
	SuspendAcknowledge   uint8 = 163
	ResumeNotification   uint8 = 164
	ResumeAcknowledge    uint8 = 165
	RATTypeUTRAN         uint8 = 1
	RATTypeGERAN         uint8 = 2
	securityModeUMTSQuad uint8 = 5
)

// MMContextUMTS is the "MM Context (UMTS Key, Quadruplets and
// Quintuplets)" IE (8.38) an MME sends to an SGSN.
type MMContextUMTS struct {
	KSI        uint8
	CK, IK     []byte
	DRX        []byte
	SubAMBRUL  uint32
	SubAMBRDL  uint32
	UsedAMBRUL uint32
	UsedAMBRDL uint32
	UENetCap   []byte
	MSNetCap   []byte
	MEI        []byte
}

// IE encodes the MM Context.
func (c *MMContextUMTS) IE(inst uint8) *IE {
	o5 := securityModeUMTSQuad<<5 | c.KSI&7
	if len(c.DRX) == 2 {
		o5 |= 0x08
	}
	o6 := byte(0) // no quintuplets or quadruplets
	if c.UsedAMBRUL != 0 || c.UsedAMBRDL != 0 {
		o6 |= 0x02
	}
	if c.SubAMBRUL != 0 || c.SubAMBRDL != 0 {
		o6 |= 0x01
	}
	b := []byte{o5, o6, 0}
	pad := func(k []byte) []byte {
		out := make([]byte, 16)
		copy(out, k)
		return out
	}
	b = append(b, pad(c.CK)...)
	b = append(b, pad(c.IK)...)
	if o5&0x08 != 0 {
		b = append(b, c.DRX...)
	}
	if o6&0x01 != 0 {
		b = binary.BigEndian.AppendUint32(b, c.SubAMBRUL)
		b = binary.BigEndian.AppendUint32(b, c.SubAMBRDL)
	}
	if o6&0x02 != 0 {
		b = binary.BigEndian.AppendUint32(b, c.UsedAMBRUL)
		b = binary.BigEndian.AppendUint32(b, c.UsedAMBRDL)
	}
	for _, v := range [][]byte{c.UENetCap, c.MSNetCap, c.MEI} {
		b = append(b, byte(len(v)))
		b = append(b, v...)
	}
	b = append(b, 0) // access restriction data
	return Raw(IEMMContextUMTSQuad, inst, b)
}

// ParseMMContextUMTS decodes the keys of a UMTS MM Context IE.
func ParseMMContextUMTS(ie *IE) (ksi uint8, ck, ik []byte, ok bool) {
	if ie == nil || len(ie.Data) < 35 || ie.Data[0]>>5 != securityModeUMTSQuad {
		return 0, nil, nil, false
	}
	return ie.Data[0] & 7, ie.Data[3:19], ie.Data[19:35], true
}

// MappedIdentity is the P-TMSI, routeing area and P-TMSI signature a UE
// derives from its GUTI when it moves to GERAN or UTRAN (TS 23.003 2.8.2.2).
type MappedIdentity struct {
	PTMSI     uint32
	LAC       uint16
	RAC       uint8
	Signature uint32 // 24 bits: M-TMSI bits 23-16, then the NAS token
}

// MTMSI recovers the M-TMSI from a mapped P-TMSI and P-TMSI signature.
func (m MappedIdentity) MTMSI() uint32 {
	return 0xc0000000 | m.PTMSI&0x3f000000 | m.Signature&0x00ff0000 | m.PTMSI&0xffff
}

// MapGUTI derives the mapped identity of a GUTI (the UE side of the
// mapping); token is the 16-bit NAS token.
func MapGUTI(mmegi uint16, mmec uint8, mtmsi uint32, token uint16) MappedIdentity {
	return MappedIdentity{
		PTMSI:     0xc0000000 | mtmsi&0x3f000000 | uint32(mmec)<<16 | mtmsi&0xffff,
		LAC:       mmegi,
		RAC:       mmec,
		Signature: mtmsi&0x00ff0000 | uint32(token),
	}
}

func init() {
	responseTypes[SuspendAcknowledge] = true
	responseTypes[ResumeAcknowledge] = true
	msgNames[SuspendNotification] = "SuspendNotification"
	msgNames[SuspendAcknowledge] = "SuspendAcknowledge"
	msgNames[ResumeNotification] = "ResumeNotification"
	msgNames[ResumeAcknowledge] = "ResumeAcknowledge"
}
