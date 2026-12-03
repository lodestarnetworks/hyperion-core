package s1ap

import "lodestarnetworks.co.uk/mme/internal/aper"

// User plane CIoT EPS optimisation (TS 36.413 8.3.7, 8.3.8): the eNodeB
// suspends a UE's RRC connection keeping its AS context and later resumes
// it, while the MME keeps the S1 association and the bearers.

// UEContextSuspendRequest builds a UE CONTEXT SUSPEND REQUEST (eNodeB).
func UEContextSuspendRequest(mme, enb uint32) *PDU {
	return New(Initiating, ProcUEContextSuspend, Reject).
		Add(IDMMEUES1APID, Reject, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Reject, EncENBUEID(enb))
}

// UEContextSuspendResponse builds a UE CONTEXT SUSPEND RESPONSE.
func UEContextSuspendResponse(mme, enb uint32) *PDU {
	return New(Successful, ProcUEContextSuspend, Reject).
		Add(IDMMEUES1APID, Ignore, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Ignore, EncENBUEID(enb))
}

// UEContextResumeRequest builds a UE CONTEXT RESUME REQUEST (eNodeB).
func UEContextResumeRequest(mme, enb uint32) *PDU {
	return New(Initiating, ProcUEContextResume, Reject).
		Add(IDMMEUES1APID, Reject, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Reject, EncENBUEID(enb))
}

// UEContextResumeResponse builds a UE CONTEXT RESUME RESPONSE carrying a
// fresh {NH, NCC} pair for the resumed AS security context.
func UEContextResumeResponse(mme, enb uint32, ncc uint8, nh []byte) *PDU {
	p := New(Successful, ProcUEContextResume, Reject).
		Add(IDMMEUES1APID, Ignore, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Ignore, EncENBUEID(enb))
	if len(nh) == 32 {
		p.Add(IDSecurityContext, Reject, EncSecurityContext(ncc, nh))
	}
	return p
}

// UEContextResumeFailure builds a UE CONTEXT RESUME FAILURE.
func UEContextResumeFailure(mme, enb uint32, c Cause) *PDU {
	return New(Unsuccessful, ProcUEContextResume, Reject).
		Add(IDMMEUES1APID, Ignore, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Ignore, EncENBUEID(enb)).
		Add(IDCause, Ignore, EncCause(c))
}

// LPPa transport (TS 36.413 8.17): positioning messages between an E-SMLC
// and the eNodeB serving a UE, relayed by the MME.
const (
	IDLPPaPDU   uint16 = 147
	IDRoutingID uint16 = 148
)

// DownlinkUEAssociatedLPPaTransport builds a DOWNLINK UE ASSOCIATED LPPA
// TRANSPORT.
func DownlinkUEAssociatedLPPaTransport(mme, enb uint32, routing uint8, pdu []byte) *PDU {
	return New(Initiating, ProcDownlinkUEAssociatedLPPa, Ignore).
		Add(IDMMEUES1APID, Reject, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Reject, EncENBUEID(enb)).
		Add(IDRoutingID, Reject, encRoutingID(routing)).
		Add(IDLPPaPDU, Reject, EncOctets(pdu))
}

// UplinkUEAssociatedLPPaTransport builds an UPLINK UE ASSOCIATED LPPA
// TRANSPORT (eNodeB side).
func UplinkUEAssociatedLPPaTransport(mme, enb uint32, routing uint8, pdu []byte) *PDU {
	return New(Initiating, ProcUplinkUEAssociatedLPPa, Ignore).
		Add(IDMMEUES1APID, Reject, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Reject, EncENBUEID(enb)).
		Add(IDRoutingID, Reject, encRoutingID(routing)).
		Add(IDLPPaPDU, Reject, EncOctets(pdu))
}

func encRoutingID(v uint8) []byte {
	return enc(func(w *aper.Writer) { w.PutConstrained(int64(v), 0, 255) })
}

// LPPaPDU returns the LPPa PDU of an LPPa transport message.
func (p *PDU) LPPaPDU() []byte {
	b := p.Get(IDLPPaPDU)
	if b == nil {
		return nil
	}
	v, err := aper.NewReader(b).GetUnconstrainedOctets()
	if err != nil {
		return nil
	}
	return v
}
