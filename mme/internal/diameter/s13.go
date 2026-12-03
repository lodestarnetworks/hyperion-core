package diameter

import (
	"context"
	"fmt"
)

// S13 (MME - EIR) constants (TS 29.272 6).
const (
	CmdECR             uint32 = 324
	AVPEquipmentStatus uint32 = 1445
)

// Equipment-Status values.
const (
	EquipmentWhitelisted uint32 = 0
	EquipmentBlacklisted uint32 = 1
	EquipmentGreylisted  uint32 = 2
)

// EquipmentStatusName names an Equipment-Status value.
func EquipmentStatusName(v uint32) string {
	switch v {
	case EquipmentWhitelisted:
		return "whitelisted"
	case EquipmentBlacklisted:
		return "blacklisted"
	case EquipmentGreylisted:
		return "greylisted"
	}
	return fmt.Sprintf("status-%d", v)
}

// MEIdentityCheck performs ECR/ECA with the EIR and returns the
// Equipment-Status for the IMEI (14 digits) and software version.
func (s *S6a) MEIdentityCheck(ctx context.Context, imei, sv, imsi string, d Destination) (uint32, error) {
	m := NewRequest(CmdECR, AppS13, true)
	m.Add(Str(AVPSessionID, 0, fmt.Sprintf("%s;%d;%d;s13", s.ID.OriginHost, s.boot, s.sess.Add(1))),
		Group(AVPVendorSpecificAppID, 0, U32(AVPVendorID, 0, Vendor3GPP), U32(AVPAuthApplicationID, 0, AppS13)),
		U32(AVPAuthSessionState, 0, 1))
	m.Add(s.ID.Origin()...)
	if d.Host != "" {
		m.Add(Str(AVPDestinationHost, 0, d.Host))
	}
	m.Add(Str(AVPDestinationRealm, 0, d.Realm))
	ti := []*AVP{Str(AVPIMEI, Vendor3GPP, imei)}
	if sv != "" {
		ti = append(ti, Str(AVPSoftwareVersion, Vendor3GPP, sv))
	}
	m.Add(Group(AVPTerminalInformation, Vendor3GPP, ti...))
	if imsi != "" {
		m.Add(Str(AVPUserName, 0, imsi))
	}
	a, err := s.Router.Send(ctx, m)
	if err != nil {
		return 0, err
	}
	if err := a.Result(); err != nil {
		return 0, err
	}
	st := a.Find(AVPEquipmentStatus, Vendor3GPP)
	if st == nil {
		return 0, fmt.Errorf("s13: ECA without Equipment-Status")
	}
	return st.Uint32(), nil
}

// AnswerS13 builds an S13 answer with the standard AVPs.
func AnswerS13(id *Identity, req *Message, result uint32, experimental bool) *Message {
	var a *Message
	if experimental {
		a = req.Answer(0)
		a.Add(ExperimentalResult(result))
	} else {
		a = req.Answer(result)
	}
	a.Add(Group(AVPVendorSpecificAppID, 0, U32(AVPVendorID, 0, Vendor3GPP), U32(AVPAuthApplicationID, 0, AppS13)),
		U32(AVPAuthSessionState, 0, 1))
	a.Add(id.Origin()...)
	return a
}
