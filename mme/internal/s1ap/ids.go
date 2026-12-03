// Package s1ap implements the S1 Application Protocol (3GPP TS 36.413)
// between the MME and eNodeBs: the APER-encoded PDU, the protocol IE
// container and codecs for every IE an MME exchanges with an eNodeB.
package s1ap

import "fmt"

// Criticality of a procedure or IE.
type Criticality uint8

// Criticality values.
const (
	Reject Criticality = 0
	Ignore Criticality = 1
	Notify Criticality = 2
)

// PDUType selects the S1AP-PDU CHOICE alternative.
type PDUType uint8

// PDU types.
const (
	Initiating   PDUType = 0
	Successful   PDUType = 1
	Unsuccessful PDUType = 2
)

// Elementary procedure codes.
const (
	ProcHandoverPreparation               uint8 = 0
	ProcHandoverResourceAllocation        uint8 = 1
	ProcHandoverNotification              uint8 = 2
	ProcPathSwitchRequest                 uint8 = 3
	ProcHandoverCancel                    uint8 = 4
	ProcERABSetup                         uint8 = 5
	ProcERABModify                        uint8 = 6
	ProcERABRelease                       uint8 = 7
	ProcERABReleaseIndication             uint8 = 8
	ProcInitialContextSetup               uint8 = 9
	ProcPaging                            uint8 = 10
	ProcDownlinkNASTransport              uint8 = 11
	ProcInitialUEMessage                  uint8 = 12
	ProcUplinkNASTransport                uint8 = 13
	ProcReset                             uint8 = 14
	ProcErrorIndication                   uint8 = 15
	ProcNASNonDeliveryIndication          uint8 = 16
	ProcS1Setup                           uint8 = 17
	ProcUEContextReleaseRequest           uint8 = 18
	ProcDownlinkS1cdma2000tunnelling      uint8 = 19
	ProcUplinkS1cdma2000tunnelling        uint8 = 20
	ProcUEContextModification             uint8 = 21
	ProcUECapabilityInfoIndication        uint8 = 22
	ProcUEContextRelease                  uint8 = 23
	ProcENBStatusTransfer                 uint8 = 24
	ProcMMEStatusTransfer                 uint8 = 25
	ProcDeactivateTrace                   uint8 = 26
	ProcTraceStart                        uint8 = 27
	ProcTraceFailureIndication            uint8 = 28
	ProcENBConfigurationUpdate            uint8 = 29
	ProcMMEConfigurationUpdate            uint8 = 30
	ProcLocationReportingControl          uint8 = 31
	ProcLocationReportingFailure          uint8 = 32
	ProcLocationReport                    uint8 = 33
	ProcOverloadStart                     uint8 = 34
	ProcOverloadStop                      uint8 = 35
	ProcWriteReplaceWarning               uint8 = 36
	ProcENBDirectInformationTransfer      uint8 = 37
	ProcMMEDirectInformationTransfer      uint8 = 38
	ProcPrivateMessage                    uint8 = 39
	ProcENBConfigurationTransfer          uint8 = 40
	ProcMMEConfigurationTransfer          uint8 = 41
	ProcCellTrafficTrace                  uint8 = 42
	ProcKill                              uint8 = 43
	ProcUERadioCapabilityMatch            uint8 = 48
	ProcPWSRestartIndication              uint8 = 49
	ProcERABModificationIndication        uint8 = 50
	ProcPWSFailureIndication              uint8 = 51
	ProcRerouteNASRequest                 uint8 = 52
	ProcUEContextModificationIndication   uint8 = 53
	ProcConnectionEstablishmentIndication uint8 = 54
	ProcUEContextSuspend                  uint8 = 55
	ProcUEContextResume                   uint8 = 56
	ProcDownlinkUEAssociatedLPPa          uint8 = 44
	ProcUplinkUEAssociatedLPPa            uint8 = 45
	ProcNASDeliveryIndication             uint8 = 57
	ProcSecondaryRATDataUsageReport       uint8 = 62
	ProcHandoverSuccess                   uint8 = 64
)

// Protocol IE identifiers.
const (
	IDMMEUES1APID                               uint16 = 0
	IDHandoverType                              uint16 = 1
	IDCause                                     uint16 = 2
	IDSourceID                                  uint16 = 3
	IDTargetID                                  uint16 = 4
	IDENBUES1APID                               uint16 = 8
	IDERABSubjecttoDataForwardingList           uint16 = 12
	IDERABtoReleaseListHOCmd                    uint16 = 13
	IDERABDataForwardingItem                    uint16 = 14
	IDERABReleaseItemBearerRelComp              uint16 = 15
	IDERABToBeSetupListBearerSUReq              uint16 = 16
	IDERABToBeSetupItemBearerSUReq              uint16 = 17
	IDERABAdmittedList                          uint16 = 18
	IDERABFailedToSetupListHOReqAck             uint16 = 19
	IDERABAdmittedItem                          uint16 = 20
	IDERABFailedtoSetupItemHOReqAck             uint16 = 21
	IDERABToBeSwitchedDLList                    uint16 = 22
	IDERABToBeSwitchedDLItem                    uint16 = 23
	IDERABToBeSetupListCtxtSUReq                uint16 = 24
	IDTraceActivation                           uint16 = 25
	IDNASPDU                                    uint16 = 26
	IDERABToBeSetupItemHOReq                    uint16 = 27
	IDERABSetupListBearerSURes                  uint16 = 28
	IDERABFailedToSetupListBearerSURes          uint16 = 29
	IDERABToBeModifiedListBearerModReq          uint16 = 30
	IDERABModifyListBearerModRes                uint16 = 31
	IDERABFailedToModifyList                    uint16 = 32
	IDERABToBeReleasedList                      uint16 = 33
	IDERABFailedToReleaseList                   uint16 = 34
	IDERABItem                                  uint16 = 35
	IDERABToBeModifiedItemBearerModReq          uint16 = 36
	IDERABModifyItemBearerModRes                uint16 = 37
	IDERABReleaseItem                           uint16 = 38
	IDERABSetupItemBearerSURes                  uint16 = 39
	IDSecurityContext                           uint16 = 40
	IDHandoverRestrictionList                   uint16 = 41
	IDUEPagingID                                uint16 = 43
	IDPagingDRX                                 uint16 = 44
	IDTAIList                                   uint16 = 46
	IDTAIItem                                   uint16 = 47
	IDERABFailedToSetupListCtxtSURes            uint16 = 48
	IDERABReleaseItemHOCmd                      uint16 = 49
	IDERABSetupItemCtxtSURes                    uint16 = 50
	IDERABSetupListCtxtSURes                    uint16 = 51
	IDERABToBeSetupItemCtxtSUReq                uint16 = 52
	IDERABToBeSetupListHOReq                    uint16 = 53
	IDCriticalityDiagnostics                    uint16 = 58
	IDGlobalENBID                               uint16 = 59
	IDENBname                                   uint16 = 60
	IDMMEname                                   uint16 = 61
	IDServedPLMNs                               uint16 = 63
	IDSupportedTAs                              uint16 = 64
	IDTimeToWait                                uint16 = 65
	IDUEAggregateMaximumBitrate                 uint16 = 66
	IDTAI                                       uint16 = 67
	IDERABReleaseListBearerRelComp              uint16 = 69
	IDSecurityKey                               uint16 = 73
	IDUERadioCapability                         uint16 = 74
	IDGUMMEIID                                  uint16 = 75
	IDDirectForwardingPathAvailability          uint16 = 79
	IDUEIdentityIndexValue                      uint16 = 80
	IDRelativeMMECapacity                       uint16 = 87
	IDSourceMMEUES1APID                         uint16 = 88
	IDENBStatusTransferTransparentContainer     uint16 = 90
	IDUEassociatedLogicalS1ConnectionItem       uint16 = 91
	IDResetType                                 uint16 = 92
	IDUEassociatedLogicalS1ConnectionListResAck uint16 = 93
	IDERABToBeSwitchedULItem                    uint16 = 94
	IDERABToBeSwitchedULList                    uint16 = 95
	IDSTMSI                                     uint16 = 96
	IDUES1APIDs                                 uint16 = 99
	IDEUTRANCGI                                 uint16 = 100
	IDOverloadResponse                          uint16 = 101
	IDSourceToTargetTransparentContainer        uint16 = 104
	IDServedGUMMEIs                             uint16 = 105
	IDSubscriberProfileIDforRFP                 uint16 = 106
	IDUESecurityCapabilities                    uint16 = 107
	IDCSFallbackIndicator                       uint16 = 108
	IDCNDomain                                  uint16 = 109
	IDERABReleasedList                          uint16 = 110
	IDTargetToSourceTransparentContainer        uint16 = 123
	IDSRVCCOperationPossible                    uint16 = 124
	IDCSGIdList                                 uint16 = 128
	IDRRCEstablishmentCause                     uint16 = 134
	IDDefaultPagingDRX                          uint16 = 137
	IDCellAccessMode                            uint16 = 145
	IDPagingPriority                            uint16 = 151
	IDGUMMEIList                                uint16 = 154
	IDRegisteredLAI                             uint16 = 159
	IDGWContextReleaseIndication                uint16 = 164
	IDGUMMEIType                                uint16 = 170
	IDUserLocationInformation                   uint16 = 189
	IDUERadioCapabilityForPaging                uint16 = 198
	IDNRUESecurityCapabilities                  uint16 = 269
)

var procNames = map[uint8]string{
	ProcUEContextSuspend: "UEContextSuspend", ProcUEContextResume: "UEContextResume",
	ProcDownlinkUEAssociatedLPPa: "DownlinkUEAssociatedLPPaTransport", ProcUplinkUEAssociatedLPPa: "UplinkUEAssociatedLPPaTransport",
	ProcHandoverPreparation: "HandoverPreparation", ProcHandoverResourceAllocation: "HandoverResourceAllocation",
	ProcHandoverNotification: "HandoverNotify", ProcPathSwitchRequest: "PathSwitchRequest",
	ProcHandoverCancel: "HandoverCancel", ProcERABSetup: "E-RABSetup", ProcERABModify: "E-RABModify",
	ProcERABRelease: "E-RABRelease", ProcERABReleaseIndication: "E-RABReleaseIndication",
	ProcInitialContextSetup: "InitialContextSetup", ProcPaging: "Paging",
	ProcDownlinkNASTransport: "DownlinkNASTransport", ProcInitialUEMessage: "InitialUEMessage",
	ProcUplinkNASTransport: "UplinkNASTransport", ProcReset: "Reset", ProcErrorIndication: "ErrorIndication",
	ProcNASNonDeliveryIndication: "NASNonDeliveryIndication", ProcS1Setup: "S1Setup",
	ProcUEContextReleaseRequest: "UEContextReleaseRequest", ProcUEContextModification: "UEContextModification",
	ProcUECapabilityInfoIndication: "UECapabilityInfoIndication", ProcUEContextRelease: "UEContextRelease",
	ProcENBStatusTransfer: "eNBStatusTransfer", ProcMMEStatusTransfer: "MMEStatusTransfer",
	ProcENBConfigurationUpdate: "eNBConfigurationUpdate", ProcMMEConfigurationUpdate: "MMEConfigurationUpdate",
	ProcLocationReport: "LocationReport", ProcOverloadStart: "OverloadStart", ProcOverloadStop: "OverloadStop",
	ProcWriteReplaceWarning: "WriteReplaceWarning", ProcENBConfigurationTransfer: "eNBConfigurationTransfer",
	ProcMMEConfigurationTransfer: "MMEConfigurationTransfer", ProcKill: "Kill",
	ProcUERadioCapabilityMatch: "UERadioCapabilityMatch", ProcERABModificationIndication: "E-RABModificationIndication",
	ProcHandoverSuccess: "HandoverSuccess", ProcSecondaryRATDataUsageReport: "SecondaryRATDataUsageReport",
}

// ProcName returns a readable procedure name.
func ProcName(code uint8) string {
	if n, ok := procNames[code]; ok {
		return n
	}
	return fmt.Sprintf("Procedure(%d)", code)
}

// Cause groups.
const (
	CauseRadioNetwork uint8 = 0
	CauseTransport    uint8 = 1
	CauseNAS          uint8 = 2
	CauseProtocol     uint8 = 3
	CauseMisc         uint8 = 4
)

var causeRoot = [5]int{36, 2, 4, 7, 6}

// Selected cause values (index within the group's enumeration).
const (
	RNUnspecified                  uint8 = 0
	RNSuccessfulHandover           uint8 = 2
	RNReleaseDueToEUTRANReason     uint8 = 3
	RNHandoverCancelled            uint8 = 4
	RNHOFailureInTarget            uint8 = 6
	RNHOTargetNotAllowed           uint8 = 7
	RNTS1RelocOverallExpiry        uint8 = 8
	RNTS1RelocPrepExpiry           uint8 = 9
	RNCellNotAvailable             uint8 = 10
	RNUnknownTargetID              uint8 = 11
	RNUnknownMMEUES1APID           uint8 = 13
	RNUnknownENBUES1APID           uint8 = 14
	RNUnknownPairUES1APID          uint8 = 15
	RNUserInactivity               uint8 = 20
	RNRadioConnectionWithUELost    uint8 = 21
	RNCSFallbackTriggered          uint8 = 23
	RNUENotAvailableForPS          uint8 = 24
	RNInteractionWithOtherProc     uint8 = 29
	RNUnknownERABID                uint8 = 30
	RNMultipleERABIDInstances      uint8 = 31
	RNEncryptionIntegrityNotSupp   uint8 = 32
	RNS1IntraSystemHOTriggered     uint8 = 33
	RNX2HOTriggered                uint8 = 35
	NASNormalRelease               uint8 = 0
	NASAuthenticationFailure       uint8 = 1
	NASDetach                      uint8 = 2
	NASUnspecified                 uint8 = 3
	TransportResourceUnavailable   uint8 = 0
	ProtoTransferSyntaxError       uint8 = 0
	ProtoAbstractSyntaxErrorReject uint8 = 1
	ProtoMsgNotCompatible          uint8 = 3
	ProtoSemanticError             uint8 = 4
	ProtoUnspecified               uint8 = 6
	MiscControlProcessingOverload  uint8 = 0
	MiscHardwareFailure            uint8 = 2
	MiscOMIntervention             uint8 = 3
	MiscUnspecified                uint8 = 4
	MiscUnknownPLMN                uint8 = 5
)

// Cause is an S1AP cause (group + value index).
type Cause struct {
	Group uint8 `json:"group"`
	Value uint8 `json:"value"`
}

var causeNames = map[[2]uint8]string{
	{CauseRadioNetwork, RNUnspecified}: "unspecified", {CauseRadioNetwork, RNSuccessfulHandover}: "successful-handover",
	{CauseRadioNetwork, RNReleaseDueToEUTRANReason}: "release-due-to-eutran-generated-reason",
	{CauseRadioNetwork, RNHandoverCancelled}:        "handover-cancelled", {CauseRadioNetwork, RNUnknownTargetID}: "unknown-targetID",
	{CauseRadioNetwork, RNUnknownMMEUES1APID}: "unknown-mme-ue-s1ap-id", {CauseRadioNetwork, RNUnknownENBUES1APID}: "unknown-enb-ue-s1ap-id",
	{CauseRadioNetwork, RNUserInactivity}: "user-inactivity", {CauseRadioNetwork, RNRadioConnectionWithUELost}: "radio-connection-with-ue-lost",
	{CauseRadioNetwork, RNCSFallbackTriggered}: "cs-fallback-triggered", {CauseRadioNetwork, RNS1IntraSystemHOTriggered}: "s1-intra-system-handover-triggered",
	{CauseRadioNetwork, RNX2HOTriggered}: "x2-handover-triggered", {CauseNAS, NASNormalRelease}: "normal-release",
	{CauseNAS, NASAuthenticationFailure}: "authentication-failure", {CauseNAS, NASDetach}: "detach", {CauseNAS, NASUnspecified}: "unspecified",
	{CauseMisc, MiscOMIntervention}: "om-intervention", {CauseMisc, MiscUnknownPLMN}: "unknown-PLMN",
}

func (c Cause) String() string {
	if n, ok := causeNames[[2]uint8{c.Group, c.Value}]; ok {
		return n
	}
	g := [...]string{"radioNetwork", "transport", "nas", "protocol", "misc"}
	if int(c.Group) < len(g) {
		return fmt.Sprintf("%s(%d)", g[c.Group], c.Value)
	}
	return fmt.Sprintf("cause(%d,%d)", c.Group, c.Value)
}

// RRC establishment causes.
const (
	RRCEmergency          uint8 = 0
	RRCHighPriorityAccess uint8 = 1
	RRCMTAccess           uint8 = 2
	RRCMOSignalling       uint8 = 3
	RRCMOData             uint8 = 4
	RRCDelayTolerant      uint8 = 5
	RRCMOVoiceCall        uint8 = 6
	RRCMOExceptionData    uint8 = 7
)

// Overload actions.
const (
	OverloadRejectNonEmergencyMODT uint8 = 0
	OverloadRejectRRCCRSignalling  uint8 = 1
	OverloadPermitEmergencyAndMT   uint8 = 2
)

// HandoverType values beyond the root (TS 36.413 9.2.1.13).
const (
	HOIntraLTE    uint8 = 0
	HOEPSTo5GS    uint8 = 5
	HOFivegsToEPS uint8 = 6
)

// IEs of the user plane CIoT optimisation (TS 36.413 9.1.21, 9.2.1.159).
const (
	IDERABFailedToResumeListResumeReq            uint16 = 235
	IDERABFailedToResumeItemResumeReq            uint16 = 236
	IDERABFailedToResumeListResumeRes            uint16 = 237
	IDERABFailedToResumeItemResumeRes            uint16 = 238
	IDUEUserPlaneCIoTSupportIndicator            uint16 = 241
	IDRRCResumeCause                             uint16 = 245
	IDInformationOnRecommendedCellsAndENBsPaging uint16 = 213
)
