package mme

// EPS-5GS interworking with N26 (TS 23.502 4.11): handover from E-UTRAN to
// NG-RAN through the AMF, plus the helpers that mark sessions of N1-capable
// UEs for interworking. Inbound 5GS to EPS mobility (idle and connected)
// reuses the S10 context-transfer and relocation code with an AMF peer.

import (
	"fmt"

	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
)

func (u *UE) capBit(idx int, mask byte) bool {
	return len(u.ueNetCap) > idx && u.ueNetCap[idx]&mask != 0
}

// n1Capable reports N1 mode support (5GS NAS) in the UE network capability.
func (u *UE) n1Capable() bool { return u.capBit(6, 0x20) }

// dcnrCapable reports dual connectivity with NR (EN-DC) support.
func (u *UE) dcnrCapable() bool { return u.capBit(6, 0x10) }

// n26 reports whether interworking with a 5G core over N26 is deployed.
func (m *MME) n26() bool {
	if m.cfg.Pool.N26 {
		return true
	}
	for _, p := range m.peers {
		if p.isAMF() {
			return true
		}
	}
	return false
}

// csrIndication builds the Create Session indication flags, adding the 5GS
// interworking indication for N1-capable UEs so the SMF+PGW-C prepares the
// PDU session for a later move to 5GS (TS 29.274 8.12, TS 23.502 4.11.1.1).
func (u *UE) csrIndication(o1, o2 byte) *gtpv2.IE {
	o := []byte{o1, o2, 0, 0, 0, 0, 0}
	if u.cpCIoT {
		o[5] |= 0x08 | 0x20 // S11-U tunnel flag, control plane only PDN connection
	}
	if u.n1Capable() && u.m.n26() {
		o[6] |= 0x20 // 5GS interworking indication
	}
	n := 7
	for n > 2 && o[n-1] == 0 {
		n--
	}
	return gtpv2.Indication(o[:n]...)
}

// handoverTo5GS runs EPS to 5GS handover via N26 (TS 23.502 4.11.1.2.1):
// the target NG-RAN node's AMF receives the UE context in a Forward
// Relocation Request.
func (u *UE) handoverTo5GS(e *evS1, fail func(s1ap.Cause, string)) {
	p := e.pdu
	_, ng, err := s1ap.DecTargetID(p.Get(s1ap.IDTargetID))
	if err != nil || ng == nil {
		fail(s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNUnknownTargetID}, "EPS to 5GS handover without an NG-RAN target")
		return
	}
	if u.sub != nil && u.sub.AccessRestriction&ardNRIn5GSNotAllowed != 0 {
		fail(s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNHOTargetNotAllowed}, "NR in 5GS not allowed by subscription")
		return
	}
	peer := u.m.peerForTA(ng.TAIPLMN, ng.TAC, true)
	if peer == nil {
		fail(s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNUnknownTargetID},
			fmt.Sprintf("no N26 AMF configured for 5GS TAC %06x", ng.TAC))
		return
	}
	tid := gtpv2.TargetID{Type: gtpv2.TargetGNB, PLMN: ng.PLMN, ID: ng.GNBID, IDLen: uint8(ng.GNBBits), TAC: ng.TAC}
	if ng.NgENB != nil {
		tid = gtpv2.TargetID{Type: gtpv2.TargetMacroNgENB, PLMN: ng.NgENB.PLMN, ID: ng.NgENB.ID, TAC: ng.TAC}
	}
	cause, _ := p.CauseIE()
	container, _ := s1ap.DecOctets(p.Get(s1ap.IDSourceToTargetTransparentContainer))
	u.procedure = "handover-to-5gs"
	u.relocateOut(e, peer, tid, s1ap.HOEPSTo5GS, cause, container, p.Has(s1ap.IDDirectForwardingPathAvailability))
}
