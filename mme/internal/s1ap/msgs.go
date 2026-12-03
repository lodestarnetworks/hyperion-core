package s1ap

import (
	"lodestarnetworks.co.uk/mme/internal/aper"
	"lodestarnetworks.co.uk/mme/internal/ident"
)

// ---- convenience accessors (missing IEs report ok=false) ----

// MMEUEID returns the MME-UE-S1AP-ID IE.
func (p *PDU) MMEUEID() (uint32, bool) {
	b := p.Get(IDMMEUES1APID)
	if b == nil {
		return 0, false
	}
	v, err := DecMMEUEID(b)
	return v, err == nil
}

// ENBUEID returns the eNB-UE-S1AP-ID IE.
func (p *PDU) ENBUEID() (uint32, bool) {
	b := p.Get(IDENBUES1APID)
	if b == nil {
		return 0, false
	}
	v, err := DecENBUEID(b)
	return v, err == nil
}

// NASPDU returns the NAS-PDU IE contents.
func (p *PDU) NASPDU() []byte {
	b := p.Get(IDNASPDU)
	if b == nil {
		return nil
	}
	v, _ := DecOctets(b)
	return v
}

// TAIIE returns the TAI IE.
func (p *PDU) TAIIE() (ident.TAI, bool) {
	b := p.Get(IDTAI)
	if b == nil {
		return ident.TAI{}, false
	}
	v, err := DecTAI(b)
	return v, err == nil
}

// ECGIIE returns the EUTRAN-CGI IE.
func (p *PDU) ECGIIE() (ident.ECGI, bool) {
	b := p.Get(IDEUTRANCGI)
	if b == nil {
		return ident.ECGI{}, false
	}
	v, err := DecECGI(b)
	return v, err == nil
}

// CauseIE returns the Cause IE.
func (p *PDU) CauseIE() (Cause, bool) {
	b := p.Get(IDCause)
	if b == nil {
		return Cause{}, false
	}
	v, err := DecCause(b)
	return v, err == nil
}

// ---- MME -> eNB messages ----

// S1SetupResponse builds an S1 SETUP RESPONSE.
func S1SetupResponse(name string, served []ServedGUMMEI, relCap uint8) *PDU {
	return New(Successful, ProcS1Setup, Reject).
		Add(IDMMEname, Ignore, EncName(name)).
		Add(IDServedGUMMEIs, Reject, EncServedGUMMEIs(served)).
		Add(IDRelativeMMECapacity, Ignore, EncU8(relCap))
}

// S1SetupFailure builds an S1 SETUP FAILURE.
func S1SetupFailure(c Cause, timeToWait int) *PDU {
	p := New(Unsuccessful, ProcS1Setup, Reject).Add(IDCause, Ignore, EncCause(c))
	if timeToWait >= 0 {
		p.Add(IDTimeToWait, Ignore, EncTimeToWait(uint8(timeToWait)))
	}
	return p
}

// MMEConfigurationUpdate builds an MME CONFIGURATION UPDATE.
func MMEConfigurationUpdate(name string, served []ServedGUMMEI, relCap uint8) *PDU {
	return New(Initiating, ProcMMEConfigurationUpdate, Reject).
		Add(IDMMEname, Ignore, EncName(name)).
		Add(IDServedGUMMEIs, Reject, EncServedGUMMEIs(served)).
		Add(IDRelativeMMECapacity, Reject, EncU8(relCap))
}

// ENBConfigurationUpdateAck builds an ENB CONFIGURATION UPDATE ACKNOWLEDGE.
func ENBConfigurationUpdateAck() *PDU {
	return New(Successful, ProcENBConfigurationUpdate, Reject)
}

// DownlinkNASTransport builds a DOWNLINK NAS TRANSPORT.
func DownlinkNASTransport(mme, enb uint32, nas []byte) *PDU {
	return New(Initiating, ProcDownlinkNASTransport, Ignore).
		Add(IDMMEUES1APID, Reject, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Reject, EncENBUEID(enb)).
		Add(IDNASPDU, Reject, EncOctets(nas))
}

// ICSRequest holds the INITIAL CONTEXT SETUP REQUEST contents.
type ICSRequest struct {
	MMEUEID, ENBUEID uint32
	AMBRDL, AMBRUL   uint64
	ERABs            []ERAB
	SecCaps          UESecCaps
	KeNB             []byte
	RadioCapability  []byte
	CSFallback       bool
	ServingPLMN      *ident.PLMN
	EquivalentPLMNs  []ident.PLMN
	SPID             uint16
	GUMMEI           *ident.GUMMEI
	NRSecCaps        *UESecCaps // EN-DC: NR UE security capabilities
	NRRestricted     bool       // EN-DC: NR as secondary RAT not allowed
	UPCIoT           bool       // the UE uses the user plane CIoT optimisation (suspend/resume)
}

// InitialContextSetupRequest builds an INITIAL CONTEXT SETUP REQUEST.
func InitialContextSetupRequest(r ICSRequest) *PDU {
	p := New(Initiating, ProcInitialContextSetup, Reject).
		Add(IDMMEUES1APID, Reject, EncMMEUEID(r.MMEUEID)).
		Add(IDENBUES1APID, Reject, EncENBUEID(r.ENBUEID)).
		Add(IDUEAggregateMaximumBitrate, Reject, EncUEAMBR(r.AMBRDL, r.AMBRUL)).
		Add(IDERABToBeSetupListCtxtSUReq, Reject, EncERABList(IDERABToBeSetupItemCtxtSUReq, Reject, KindSetupCtxtReq, r.ERABs)).
		Add(IDUESecurityCapabilities, Reject, EncUESecCaps(r.SecCaps)).
		Add(IDSecurityKey, Reject, EncSecurityKey(r.KeNB))
	if r.ServingPLMN != nil {
		p.Add(IDHandoverRestrictionList, Ignore, EncHandoverRestrictionList(*r.ServingPLMN, r.EquivalentPLMNs))
	}
	if len(r.RadioCapability) > 0 {
		p.Add(IDUERadioCapability, Ignore, EncOctets(r.RadioCapability))
	}
	if r.SPID != 0 {
		p.Add(IDSubscriberProfileIDforRFP, Ignore, encSPID(r.SPID))
	}
	if r.CSFallback {
		p.Add(IDCSFallbackIndicator, Reject, EncEnumExt0())
	}
	if r.GUMMEI != nil {
		p.Add(IDGUMMEIID, Ignore, EncGUMMEI(*r.GUMMEI))
	}
	if r.NRSecCaps != nil {
		p.Add(IDNRUESecurityCapabilities, Ignore, EncUESecCaps(*r.NRSecCaps))
	}
	if r.NRRestricted {
		p.Add(IDNRRestrictionInEPSAsSecondaryRAT, Ignore, EncEnumExt0())
	}
	if r.UPCIoT {
		p.Add(IDUEUserPlaneCIoTSupportIndicator, Ignore, EncEnumExt0())
	}
	return p
}

func encSPID(v uint16) []byte {
	if v < 1 || v > 256 {
		return nil
	}
	return EncU8(uint8(v - 1))
}

// UEContextReleaseCommand builds a UE CONTEXT RELEASE COMMAND. If enb is
// nil only the MME-UE-S1AP-ID is used.
func UEContextReleaseCommand(mme uint32, enb *uint32, c Cause) *PDU {
	return New(Initiating, ProcUEContextRelease, Reject).
		Add(IDUES1APIDs, Reject, EncUES1APIDs(mme, enb)).
		Add(IDCause, Ignore, EncCause(c))
}

// Paging builds a PAGING message.
func Paging(idIndex uint16, s STMSI, imsi string, cs bool, tais []ident.TAI, drx *uint8, priority *uint8) *PDU {
	p := New(Initiating, ProcPaging, Ignore).
		Add(IDUEIdentityIndexValue, Ignore, EncUEIdentityIndex(idIndex))
	if imsi != "" {
		p.Add(IDUEPagingID, Ignore, EncUEPagingIDIMSI(imsi))
	} else {
		p.Add(IDUEPagingID, Ignore, EncUEPagingIDSTMSI(s))
	}
	if drx != nil {
		p.Add(IDPagingDRX, Ignore, EncPagingDRX(*drx))
	}
	dom := uint8(0)
	if cs {
		dom = 1
	}
	p.Add(IDCNDomain, Ignore, EncCNDomain(dom)).
		Add(IDTAIList, Ignore, EncTAIList(tais))
	if priority != nil {
		p.Add(IDPagingPriority, Ignore, enc8Enum(*priority, 8))
	}
	return p
}

func enc8Enum(v uint8, root int) []byte {
	return enc(func(w *aper.Writer) { w.PutEnumerated(int(v), root, true) })
}

// ERABSetupRequest builds an E-RAB SETUP REQUEST.
func ERABSetupRequest(mme, enb uint32, ambrDL, ambrUL uint64, erabs []ERAB) *PDU {
	p := New(Initiating, ProcERABSetup, Reject).
		Add(IDMMEUES1APID, Reject, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Reject, EncENBUEID(enb))
	if ambrDL != 0 || ambrUL != 0 {
		p.Add(IDUEAggregateMaximumBitrate, Reject, EncUEAMBR(ambrDL, ambrUL))
	}
	return p.Add(IDERABToBeSetupListBearerSUReq, Reject, EncERABList(IDERABToBeSetupItemBearerSUReq, Reject, KindSetupBearerReq, erabs))
}

// ERABModifyRequest builds an E-RAB MODIFY REQUEST.
func ERABModifyRequest(mme, enb uint32, ambrDL, ambrUL uint64, erabs []ERAB) *PDU {
	p := New(Initiating, ProcERABModify, Reject).
		Add(IDMMEUES1APID, Reject, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Reject, EncENBUEID(enb))
	if ambrDL != 0 || ambrUL != 0 {
		p.Add(IDUEAggregateMaximumBitrate, Reject, EncUEAMBR(ambrDL, ambrUL))
	}
	return p.Add(IDERABToBeModifiedListBearerModReq, Reject, EncERABList(IDERABToBeModifiedItemBearerModReq, Reject, KindModifyReq, erabs))
}

// ERABReleaseCommand builds an E-RAB RELEASE COMMAND.
func ERABReleaseCommand(mme, enb uint32, ambrDL, ambrUL uint64, erabs []ERAB, nas []byte) *PDU {
	p := New(Initiating, ProcERABRelease, Reject).
		Add(IDMMEUES1APID, Reject, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Reject, EncENBUEID(enb))
	if ambrDL != 0 || ambrUL != 0 {
		p.Add(IDUEAggregateMaximumBitrate, Reject, EncUEAMBR(ambrDL, ambrUL))
	}
	p.Add(IDERABToBeReleasedList, Ignore, EncERABList(IDERABItem, Ignore, KindWithCause, erabs))
	if nas != nil {
		p.Add(IDNASPDU, Ignore, EncOctets(nas))
	}
	return p
}

// PathSwitchRequestAck builds a PATH SWITCH REQUEST ACKNOWLEDGE.
func PathSwitchRequestAck(mme, enb uint32, ncc uint8, nh []byte, release []ERAB, ambrDL, ambrUL uint64) *PDU {
	p := New(Successful, ProcPathSwitchRequest, Reject).
		Add(IDMMEUES1APID, Ignore, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Ignore, EncENBUEID(enb))
	if ambrDL != 0 || ambrUL != 0 {
		p.Add(IDUEAggregateMaximumBitrate, Ignore, EncUEAMBR(ambrDL, ambrUL))
	}
	if len(release) > 0 {
		p.Add(IDERABToBeReleasedList, Ignore, EncERABList(IDERABItem, Ignore, KindWithCause, release))
	}
	return p.Add(IDSecurityContext, Reject, EncSecurityContext(ncc, nh))
}

// PathSwitchRequestFailure builds a PATH SWITCH REQUEST FAILURE.
func PathSwitchRequestFailure(mme, enb uint32, c Cause) *PDU {
	return New(Unsuccessful, ProcPathSwitchRequest, Reject).
		Add(IDMMEUES1APID, Ignore, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Ignore, EncENBUEID(enb)).
		Add(IDCause, Ignore, EncCause(c))
}

// HORequest holds HANDOVER REQUEST contents.
type HORequest struct {
	MMEUEID         uint32
	HandoverType    uint8
	Cause           Cause
	AMBRDL, AMBRUL  uint64
	ERABs           []ERAB
	Container       []byte
	SecCaps         UESecCaps
	NCC             uint8
	NH              []byte
	ServingPLMN     *ident.PLMN
	EquivalentPLMNs []ident.PLMN
	GUMMEI          *ident.GUMMEI
	NRSecCaps       *UESecCaps
}

// HandoverRequest builds a HANDOVER REQUEST.
func HandoverRequest(r HORequest) *PDU {
	p := New(Initiating, ProcHandoverResourceAllocation, Reject).
		Add(IDMMEUES1APID, Reject, EncMMEUEID(r.MMEUEID)).
		Add(IDHandoverType, Reject, EncHandoverType(r.HandoverType)).
		Add(IDCause, Ignore, EncCause(r.Cause)).
		Add(IDUEAggregateMaximumBitrate, Reject, EncUEAMBR(r.AMBRDL, r.AMBRUL)).
		Add(IDERABToBeSetupListHOReq, Reject, EncERABList(IDERABToBeSetupItemHOReq, Reject, KindHOReq, r.ERABs)).
		Add(IDSourceToTargetTransparentContainer, Reject, EncOctets(r.Container)).
		Add(IDUESecurityCapabilities, Reject, EncUESecCaps(r.SecCaps))
	if r.ServingPLMN != nil {
		p.Add(IDHandoverRestrictionList, Ignore, EncHandoverRestrictionList(*r.ServingPLMN, r.EquivalentPLMNs))
	}
	p.Add(IDSecurityContext, Reject, EncSecurityContext(r.NCC, r.NH))
	if r.GUMMEI != nil {
		p.Add(IDGUMMEIID, Ignore, EncGUMMEI(*r.GUMMEI))
	}
	if r.NRSecCaps != nil {
		p.Add(IDNRUESecurityCapabilities, Ignore, EncUESecCaps(*r.NRSecCaps))
	}
	return p
}

// HandoverCommand builds a HANDOVER COMMAND.
func HandoverCommand(mme, enb uint32, hoType uint8, fwd, release []ERAB, container []byte) *PDU {
	p := New(Successful, ProcHandoverPreparation, Reject).
		Add(IDMMEUES1APID, Reject, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Reject, EncENBUEID(enb)).
		Add(IDHandoverType, Reject, EncHandoverType(hoType))
	if len(fwd) > 0 {
		p.Add(IDERABSubjecttoDataForwardingList, Ignore, EncERABList(IDERABDataForwardingItem, Ignore, KindDataFwd, fwd))
	}
	if len(release) > 0 {
		p.Add(IDERABtoReleaseListHOCmd, Ignore, EncERABList(IDERABItem, Ignore, KindWithCause, release))
	}
	return p.Add(IDTargetToSourceTransparentContainer, Reject, EncOctets(container))
}

// HandoverPreparationFailure builds a HANDOVER PREPARATION FAILURE.
func HandoverPreparationFailure(mme, enb uint32, c Cause) *PDU {
	return New(Unsuccessful, ProcHandoverPreparation, Reject).
		Add(IDMMEUES1APID, Ignore, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Ignore, EncENBUEID(enb)).
		Add(IDCause, Ignore, EncCause(c))
}

// MMEStatusTransfer builds an MME STATUS TRANSFER carrying the container
// received in the eNB STATUS TRANSFER.
func MMEStatusTransfer(mme, enb uint32, rawContainer []byte) *PDU {
	return New(Initiating, ProcMMEStatusTransfer, Ignore).
		Add(IDMMEUES1APID, Reject, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Reject, EncENBUEID(enb)).
		Add(IDENBStatusTransferTransparentContainer, Reject, rawContainer)
}

// HandoverCancelAck builds a HANDOVER CANCEL ACKNOWLEDGE.
func HandoverCancelAck(mme, enb uint32) *PDU {
	return New(Successful, ProcHandoverCancel, Reject).
		Add(IDMMEUES1APID, Ignore, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Ignore, EncENBUEID(enb))
}

// ResetAcknowledge builds a RESET ACKNOWLEDGE.
func ResetAcknowledge(conns []UEConn) *PDU {
	p := New(Successful, ProcReset, Reject)
	if len(conns) > 0 {
		p.Add(IDUEassociatedLogicalS1ConnectionListResAck, Ignore, EncUEConnListResAck(conns))
	}
	return p
}

// Reset builds an MME-initiated RESET.
func Reset(c Cause, conns []UEConn) *PDU {
	return New(Initiating, ProcReset, Reject).
		Add(IDCause, Ignore, EncCause(c)).
		Add(IDResetType, Reject, EncResetType(conns))
}

// ErrorIndication builds an ERROR INDICATION.
func ErrorIndication(mme, enb *uint32, c Cause) *PDU {
	p := New(Initiating, ProcErrorIndication, Ignore)
	if mme != nil {
		p.Add(IDMMEUES1APID, Ignore, EncMMEUEID(*mme))
	}
	if enb != nil {
		p.Add(IDENBUES1APID, Ignore, EncENBUEID(*enb))
	}
	return p.Add(IDCause, Ignore, EncCause(c))
}

// UEContextModificationRequest builds a UE CONTEXT MODIFICATION REQUEST.
func UEContextModificationRequest(mme, enb uint32, csfb bool, ambrDL, ambrUL uint64, lai []byte) *PDU {
	p := New(Initiating, ProcUEContextModification, Reject).
		Add(IDMMEUES1APID, Reject, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Reject, EncENBUEID(enb))
	if ambrDL != 0 || ambrUL != 0 {
		p.Add(IDUEAggregateMaximumBitrate, Ignore, EncUEAMBR(ambrDL, ambrUL))
	}
	if csfb {
		p.Add(IDCSFallbackIndicator, Reject, EncEnumExt0())
	}
	if lai != nil {
		p.Add(IDRegisteredLAI, Ignore, lai)
	}
	return p
}

// OverloadStart builds an OVERLOAD START.
func OverloadStart(action uint8, gummeis []ident.GUMMEI) *PDU {
	return New(Initiating, ProcOverloadStart, Ignore).
		Add(IDOverloadResponse, Reject, EncOverloadResponse(action)).
		Add(IDGUMMEIList, Ignore, EncGUMMEIList(gummeis))
}

// OverloadStop builds an OVERLOAD STOP.
func OverloadStop(gummeis []ident.GUMMEI) *PDU {
	return New(Initiating, ProcOverloadStop, Reject).
		Add(IDGUMMEIList, Ignore, EncGUMMEIList(gummeis))
}

// ---- eNB -> MME messages (used by the simulator and tests) ----

// S1SetupRequest builds an S1 SETUP REQUEST.
func S1SetupRequest(id GlobalENBID, name string, tas []SupportedTA, drx uint8) *PDU {
	return New(Initiating, ProcS1Setup, Reject).
		Add(IDGlobalENBID, Reject, EncGlobalENBID(id)).
		Add(IDENBname, Ignore, EncName(name)).
		Add(IDSupportedTAs, Reject, EncSupportedTAs(tas)).
		Add(IDDefaultPagingDRX, Ignore, EncPagingDRX(drx))
}

// InitialUEMessage builds an INITIAL UE MESSAGE.
func InitialUEMessage(enb uint32, nas []byte, tai ident.TAI, ecgi ident.ECGI, cause uint8, stmsi *STMSI, gummei *ident.GUMMEI) *PDU {
	p := New(Initiating, ProcInitialUEMessage, Ignore).
		Add(IDENBUES1APID, Reject, EncENBUEID(enb)).
		Add(IDNASPDU, Reject, EncOctets(nas)).
		Add(IDTAI, Reject, EncTAI(tai)).
		Add(IDEUTRANCGI, Ignore, EncECGI(ecgi)).
		Add(IDRRCEstablishmentCause, Ignore, EncRRCCause(cause))
	if stmsi != nil {
		p.Add(IDSTMSI, Reject, EncSTMSI(*stmsi))
	}
	if gummei != nil {
		p.Add(IDGUMMEIID, Reject, EncGUMMEI(*gummei))
	}
	return p
}

// UplinkNASTransport builds an UPLINK NAS TRANSPORT.
func UplinkNASTransport(mme, enb uint32, nas []byte, tai ident.TAI, ecgi ident.ECGI) *PDU {
	return New(Initiating, ProcUplinkNASTransport, Ignore).
		Add(IDMMEUES1APID, Reject, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Reject, EncENBUEID(enb)).
		Add(IDNASPDU, Reject, EncOctets(nas)).
		Add(IDEUTRANCGI, Ignore, EncECGI(ecgi)).
		Add(IDTAI, Ignore, EncTAI(tai))
}

// InitialContextSetupResponse builds an INITIAL CONTEXT SETUP RESPONSE.
func InitialContextSetupResponse(mme, enb uint32, ok, failed []ERAB) *PDU {
	p := New(Successful, ProcInitialContextSetup, Reject).
		Add(IDMMEUES1APID, Ignore, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Ignore, EncENBUEID(enb)).
		Add(IDERABSetupListCtxtSURes, Ignore, EncERABList(IDERABSetupItemCtxtSURes, Ignore, KindSetupRes, ok))
	if len(failed) > 0 {
		p.Add(IDERABFailedToSetupListCtxtSURes, Ignore, EncERABList(IDERABItem, Ignore, KindWithCause, failed))
	}
	return p
}

// UEContextReleaseRequest builds a UE CONTEXT RELEASE REQUEST.
func UEContextReleaseRequest(mme, enb uint32, c Cause) *PDU {
	return New(Initiating, ProcUEContextReleaseRequest, Ignore).
		Add(IDMMEUES1APID, Reject, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Reject, EncENBUEID(enb)).
		Add(IDCause, Ignore, EncCause(c))
}

// UEContextReleaseComplete builds a UE CONTEXT RELEASE COMPLETE.
func UEContextReleaseComplete(mme, enb uint32) *PDU {
	return New(Successful, ProcUEContextRelease, Reject).
		Add(IDMMEUES1APID, Ignore, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Ignore, EncENBUEID(enb))
}

// ERABSetupResponse builds an E-RAB SETUP RESPONSE.
func ERABSetupResponse(mme, enb uint32, ok, failed []ERAB) *PDU {
	p := New(Successful, ProcERABSetup, Reject).
		Add(IDMMEUES1APID, Ignore, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Ignore, EncENBUEID(enb))
	if len(ok) > 0 {
		p.Add(IDERABSetupListBearerSURes, Ignore, EncERABList(IDERABSetupItemBearerSURes, Ignore, KindSetupRes, ok))
	}
	if len(failed) > 0 {
		p.Add(IDERABFailedToSetupListBearerSURes, Ignore, EncERABList(IDERABItem, Ignore, KindWithCause, failed))
	}
	return p
}

// ERABReleaseResponse builds an E-RAB RELEASE RESPONSE.
func ERABReleaseResponse(mme, enb uint32, ids []uint8) *PDU {
	items := make([]ERAB, len(ids))
	for i, id := range ids {
		items[i].ID = id
	}
	return New(Successful, ProcERABRelease, Reject).
		Add(IDMMEUES1APID, Ignore, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Ignore, EncENBUEID(enb)).
		Add(IDERABReleaseListBearerRelComp, Ignore, EncERABList(IDERABReleaseItemBearerRelComp, Ignore, KindIDOnly, items))
}

// ERABModifyResponse builds an E-RAB MODIFY RESPONSE.
func ERABModifyResponse(mme, enb uint32, ids []uint8) *PDU {
	items := make([]ERAB, len(ids))
	for i, id := range ids {
		items[i].ID = id
	}
	return New(Successful, ProcERABModify, Reject).
		Add(IDMMEUES1APID, Ignore, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Ignore, EncENBUEID(enb)).
		Add(IDERABModifyListBearerModRes, Ignore, EncERABList(IDERABModifyItemBearerModRes, Ignore, KindIDOnly, items))
}

// PathSwitchRequest builds a PATH SWITCH REQUEST.
func PathSwitchRequest(enb, srcMME uint32, dl []ERAB, ecgi ident.ECGI, tai ident.TAI, caps UESecCaps) *PDU {
	return New(Initiating, ProcPathSwitchRequest, Reject).
		Add(IDENBUES1APID, Reject, EncENBUEID(enb)).
		Add(IDERABToBeSwitchedDLList, Reject, EncERABList(IDERABToBeSwitchedDLItem, Reject, KindSetupRes, dl)).
		Add(IDSourceMMEUES1APID, Reject, EncMMEUEID(srcMME)).
		Add(IDEUTRANCGI, Ignore, EncECGI(ecgi)).
		Add(IDTAI, Ignore, EncTAI(tai)).
		Add(IDUESecurityCapabilities, Ignore, EncUESecCaps(caps))
}

// UECapabilityInfoIndication builds a UE CAPABILITY INFO INDICATION.
func UECapabilityInfoIndication(mme, enb uint32, radioCap []byte) *PDU {
	return New(Initiating, ProcUECapabilityInfoIndication, Ignore).
		Add(IDMMEUES1APID, Reject, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Reject, EncENBUEID(enb)).
		Add(IDUERadioCapability, Ignore, EncOctets(radioCap))
}

// HandoverRequired builds a HANDOVER REQUIRED.
func HandoverRequired(mme, enb uint32, c Cause, target TargetENB, direct bool, container []byte) *PDU {
	p := New(Initiating, ProcHandoverPreparation, Reject).
		Add(IDMMEUES1APID, Reject, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Reject, EncENBUEID(enb)).
		Add(IDHandoverType, Reject, EncHandoverType(0)).
		Add(IDCause, Ignore, EncCause(c)).
		Add(IDTargetID, Reject, EncTargetENB(target))
	if direct {
		p.Add(IDDirectForwardingPathAvailability, Ignore, EncEnumExt0())
	}
	return p.Add(IDSourceToTargetTransparentContainer, Reject, EncOctets(container))
}

// HandoverRequiredTo5GS builds a HANDOVER REQUIRED for an EPS to 5GS
// handover towards an NG-RAN node.
func HandoverRequiredTo5GS(mme, enb uint32, c Cause, target TargetNGRAN, direct bool, container []byte) *PDU {
	p := New(Initiating, ProcHandoverPreparation, Reject).
		Add(IDMMEUES1APID, Reject, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Reject, EncENBUEID(enb)).
		Add(IDHandoverType, Reject, EncHandoverType(HOEPSTo5GS)).
		Add(IDCause, Ignore, EncCause(c)).
		Add(IDTargetID, Reject, EncTargetNGRAN(target))
	if direct {
		p.Add(IDDirectForwardingPathAvailability, Ignore, EncEnumExt0())
	}
	return p.Add(IDSourceToTargetTransparentContainer, Reject, EncOctets(container))
}

// HandoverRequestAcknowledge builds a HANDOVER REQUEST ACKNOWLEDGE.
func HandoverRequestAcknowledge(mme, enb uint32, admitted []ERAB, container []byte) *PDU {
	return New(Successful, ProcHandoverResourceAllocation, Reject).
		Add(IDMMEUES1APID, Ignore, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Ignore, EncENBUEID(enb)).
		Add(IDERABAdmittedList, Ignore, EncERABList(IDERABAdmittedItem, Ignore, KindAdmitted, admitted)).
		Add(IDTargetToSourceTransparentContainer, Reject, EncOctets(container))
}

// HandoverNotify builds a HANDOVER NOTIFY.
func HandoverNotify(mme, enb uint32, ecgi ident.ECGI, tai ident.TAI) *PDU {
	return New(Initiating, ProcHandoverNotification, Ignore).
		Add(IDMMEUES1APID, Reject, EncMMEUEID(mme)).
		Add(IDENBUES1APID, Reject, EncENBUEID(enb)).
		Add(IDEUTRANCGI, Ignore, EncECGI(ecgi)).
		Add(IDTAI, Ignore, EncTAI(tai))
}
