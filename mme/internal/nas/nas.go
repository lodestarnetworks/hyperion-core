// Package nas implements the EPS Non-Access-Stratum protocol (3GPP TS
// 24.301): a table-driven codec for every EMM and ESM message, the
// information element helpers an MME needs, and the NAS security layer.
package nas

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Protocol discriminators.
const (
	PDESM uint8 = 0x02
	PDEMM uint8 = 0x07
)

// Security header types.
const (
	SHTPlain                uint8 = 0
	SHTIntegrity            uint8 = 1
	SHTIntegrityCiphered    uint8 = 2
	SHTIntegrityNew         uint8 = 3
	SHTIntegrityCipheredNew uint8 = 4
	SHTServiceRequest       uint8 = 12
)

// EMM message types.
const (
	AttachRequest         uint8 = 0x41
	AttachAccept          uint8 = 0x42
	AttachComplete        uint8 = 0x43
	AttachReject          uint8 = 0x44
	DetachRequest         uint8 = 0x45
	DetachAccept          uint8 = 0x46
	TAURequest            uint8 = 0x48
	TAUAccept             uint8 = 0x49
	TAUComplete           uint8 = 0x4a
	TAUReject             uint8 = 0x4b
	ExtServiceRequest     uint8 = 0x4c
	CPServiceRequest      uint8 = 0x4d // CONTROL PLANE SERVICE REQUEST (CIoT)
	ServiceAccept         uint8 = 0x4f
	ServiceReject         uint8 = 0x4e
	GUTIReallocCommand    uint8 = 0x50
	GUTIReallocComplete   uint8 = 0x51
	AuthRequest           uint8 = 0x52
	AuthResponse          uint8 = 0x53
	AuthReject            uint8 = 0x54
	AuthFailure           uint8 = 0x5c
	IdentityRequest       uint8 = 0x55
	IdentityResponse      uint8 = 0x56
	SecurityModeCommand   uint8 = 0x5d
	SecurityModeComplete  uint8 = 0x5e
	SecurityModeReject    uint8 = 0x5f
	EMMStatus             uint8 = 0x60
	EMMInformation        uint8 = 0x61
	DLNASTransport        uint8 = 0x62
	ULNASTransport        uint8 = 0x63
	DLGenericNASTransport uint8 = 0x68
	ULGenericNASTransport uint8 = 0x69
	CSServiceNotification uint8 = 0x64
	ServiceRequestShort   uint8 = 0xff // pseudo type for the short-format SERVICE REQUEST
)

// ESM message types.
const (
	ActDefaultBearerReq   uint8 = 0xc1
	ActDefaultBearerAcc   uint8 = 0xc2
	ActDefaultBearerRej   uint8 = 0xc3
	ActDedicatedBearerReq uint8 = 0xc5
	ActDedicatedBearerAcc uint8 = 0xc6
	ActDedicatedBearerRej uint8 = 0xc7
	ModifyBearerReq       uint8 = 0xc9
	ModifyBearerAcc       uint8 = 0xca
	ModifyBearerRej       uint8 = 0xcb
	DeactBearerReq        uint8 = 0xcd
	DeactBearerAcc        uint8 = 0xce
	PDNConnectivityReq    uint8 = 0xd0
	PDNConnectivityRej    uint8 = 0xd1
	PDNDisconnectReq      uint8 = 0xd2
	PDNDisconnectRej      uint8 = 0xd3
	BearerResAllocReq     uint8 = 0xd4
	BearerResAllocRej     uint8 = 0xd5
	BearerResModReq       uint8 = 0xd6
	BearerResModRej       uint8 = 0xd7
	ESMInfoRequest        uint8 = 0xd9
	ESMDummyMessage       uint8 = 0xdc
	ESMDataTransport      uint8 = 0xeb
	ESMInfoResponse       uint8 = 0xda
	ESMNotification       uint8 = 0xdb
	ESMStatus             uint8 = 0xe8
)

// Field names used by the message specifications.
const (
	FAttachType          = "AttachType"
	FNASKSI              = "NASKSI"
	FEPSMobileID         = "EPSMobileID"
	FUENetCap            = "UENetCap"
	FESMContainer        = "ESMContainer"
	FOldPTMSISig         = "OldPTMSISig"
	FAdditionalGUTI      = "AdditionalGUTI"
	FLastVisitedTAI      = "LastVisitedTAI"
	FDRX                 = "DRX"
	FMSNetCap            = "MSNetCap"
	FOldLAI              = "OldLAI"
	FTMSIStatus          = "TMSIStatus"
	FMSClassmark2        = "MSClassmark2"
	FMSClassmark3        = "MSClassmark3"
	FSupportedCodecs     = "SupportedCodecs"
	FAdditionalUpdType   = "AdditionalUpdateType"
	FVoiceDomainPref     = "VoiceDomainPref"
	FDeviceProperties    = "DeviceProperties"
	FOldGUTIType         = "OldGUTIType"
	FMSNetFeatSupport    = "MSNetFeatSupport"
	FTMSINRI             = "TMSINRI"
	FT3324               = "T3324"
	FT3412Ext            = "T3412Ext"
	FEDRX                = "EDRX"
	FUEAddSecCap         = "UEAddSecCap"
	FUEStatus            = "UEStatus"
	FAddInfoReq          = "AddInfoReq"
	FN1UENetCap          = "N1UENetCap"
	FAttachResult        = "AttachResult"
	FSpare               = "Spare"
	FT3412               = "T3412"
	FTAIList             = "TAIList"
	FGUTI                = "GUTI"
	FLAI                 = "LAI"
	FMSIdentity          = "MSIdentity"
	FEMMCause            = "EMMCause"
	FT3402               = "T3402"
	FT3423               = "T3423"
	FEquivPLMNs          = "EquivPLMNs"
	FEmergencyNumList    = "EmergencyNumList"
	FEPSNetFeatSupport   = "EPSNetFeatSupport"
	FAddUpdateResult     = "AddUpdateResult"
	FT3346               = "T3346"
	FExtEMMCause         = "ExtEMMCause"
	FDetachType          = "DetachType"
	FUpdateType          = "UpdateType"
	FOldGUTI             = "OldGUTI"
	FNonCurrentKSI       = "NonCurrentKSI"
	FNonceUE             = "NonceUE"
	FUERadioCapUpdNeeded = "UERadioCapUpdateNeeded"
	FEPSBearerCtxStatus  = "EPSBearerCtxStatus"
	FUpdateResult        = "UpdateResult"
	FServiceType         = "ServiceType"
	FMTMSI               = "MTMSI"
	FCSFBResponse        = "CSFBResponse"
	FT3442               = "T3442"
	FRAND                = "RAND"
	FAUTN                = "AUTN"
	FRES                 = "RES"
	FAUTS                = "AUTS"
	FIDType              = "IDType"
	FMobileID            = "MobileID"
	FSelectedAlgs        = "SelectedAlgs"
	FReplayedUESecCap    = "ReplayedUESecCap"
	FIMEISVRequest       = "IMEISVRequest"
	FIMEISV              = "IMEISV"
	FReplayedNASMsg      = "ReplayedNASMsg"
	FFullName            = "FullName"
	FShortName           = "ShortName"
	FLocalTZ             = "LocalTZ"
	FUTCAndTZ            = "UTCAndTZ"
	FDST                 = "DST"
	FNASContainer        = "NASContainer"
	FGenericType         = "GenericMessageContainerType"
	FGenericContainer    = "GenericMessageContainer"
	FAdditionalInfo      = "AdditionalInformation"
	FPagingIdentity      = "PagingIdentity"
	FEPSQoS              = "EPSQoS"
	FAPN                 = "APN"
	FPDNAddress          = "PDNAddress"
	FAPNAMBR             = "APNAMBR"
	FESMCause            = "ESMCause"
	FPCO                 = "PCO"
	FEPCO                = "EPCO"
	FLinkedEBI           = "LinkedEBI"
	FTFT                 = "TFT"
	FNewEPSQoS           = "NewEPSQoS"
	FRequestType         = "RequestType"
	FPDNType             = "PDNType"
	FESMInfoFlag         = "ESMInfoTransferFlag"
	FBackoffTimer        = "BackoffTimer"
	FTFA                 = "TrafficFlowAggregate"
	FRequiredQoS         = "RequiredQoS"
	FEBIForPF            = "EBIForPacketFilter"
	FNotificationInd     = "NotificationIndicator"
	FT3396               = "T3396"
	FExtEPSQoS           = "ExtEPSQoS"
	FExtAPNAMBR          = "ExtAPNAMBR"
	FRadioPriority       = "RadioPriority"
	FTI                  = "TransactionIdentifier"
	FNegQoS              = "NegotiatedQoS"
	FLLCSAPI             = "LLCSAPI"
	FPFI                 = "PacketFlowID"
	FConnectivityType    = "ConnectivityType"
	FWLANOffload         = "WLANOffload"
	FHdrComp             = "HeaderCompression"
	FCPOnly              = "ControlPlaneOnly"
	FReattemptInd        = "ReattemptIndicator"
	FNBIFOM              = "NBIFOM"
	FServingPLMNRate     = "ServingPLMNRateControl"
	FSMSServicesStatus   = "SMSServicesStatus"
	FNetworkPolicy       = "NetworkPolicy"
	FDCNID               = "DCNID"
	FT3448               = "T3448"
	FCPServiceType       = "CPServiceType"
	FUserData            = "UserDataContainer"
	FReleaseAssist       = "ReleaseAssistanceIndication"
	FT3447               = "T3447"
	FExtEmergencyNumList = "ExtEmergencyNumList"
	FCipheringKeyData    = "CipheringKeyData"
	FNon3GPPPolicy       = "Non3GPPPolicy"
	FGPRSCKSN            = "GPRSCKSN"
	FHashMME             = "HashMME"
	FNonceMME            = "NonceMME"
	FReplayedNonceUE     = "ReplayedNonceUE"
	FReplayedUEAddSec    = "ReplayedUEAddSecCap"
	FHdrCompStatus       = "HeaderCompressionStatus"
	FCLI                 = "CLI"
	FSSCode              = "SSCode"
	FLCSIndicator        = "LCSIndicator"
	FLCSClientID         = "LCSClientID"
)

type fieldKind uint8

const (
	fHalf fieldKind = iota // mandatory V ½ (first of a pair is the low nibble)
	fV                     // mandatory V of fixed length n
	fLV                    // mandatory LV
	fLVE                   // mandatory LV-E
	oTV1                   // optional type 1 (IEI nibble + value nibble)
	oTV                    // optional TV, n octets total including IEI
	oTLV                   // optional TLV
	oTLVE                  // optional TLV-E
)

type field struct {
	name string
	kind fieldKind
	iei  uint8
	n    int
}

func half(n string) field                 { return field{name: n, kind: fHalf} }
func v(n string, l int) field             { return field{name: n, kind: fV, n: l} }
func lv(n string) field                   { return field{name: n, kind: fLV} }
func lve(n string) field                  { return field{name: n, kind: fLVE} }
func tv1(iei uint8, n string) field       { return field{name: n, kind: oTV1, iei: iei} }
func tv(iei uint8, n string, l int) field { return field{name: n, kind: oTV, iei: iei, n: l} }
func tlv(iei uint8, n string) field       { return field{name: n, kind: oTLV, iei: iei} }
func tlve(iei uint8, n string) field      { return field{name: n, kind: oTLVE, iei: iei} }

type specKey struct {
	pd, typ uint8
	dl      bool // only distinguishes DETACH REQUEST
}

var specs = map[specKey][]field{}

func reg(pd, typ uint8, f ...field) {
	specs[specKey{pd, typ, false}] = f
	specs[specKey{pd, typ, true}] = f
}

func init() {
	attachOpt := []field{
		tv(0x19, FOldPTMSISig, 4), tlv(0x50, FAdditionalGUTI), tv(0x52, FLastVisitedTAI, 6), tv(0x5c, FDRX, 3),
		tlv(0x31, FMSNetCap), tv(0x13, FOldLAI, 6), tv1(0x90, FTMSIStatus), tlv(0x11, FMSClassmark2),
		tlv(0x20, FMSClassmark3), tlv(0x40, FSupportedCodecs), tv1(0xf0, FAdditionalUpdType), tlv(0x5d, FVoiceDomainPref),
		tv1(0xd0, FDeviceProperties), tv1(0xe0, FOldGUTIType), tv1(0xc0, FMSNetFeatSupport), tlv(0x10, FTMSINRI),
		tlv(0x6a, FT3324), tlv(0x5e, FT3412Ext), tlv(0x6e, FEDRX), tlv(0x6f, FUEAddSecCap), tlv(0x6d, FUEStatus),
		tv(0x17, FAddInfoReq, 2), tlv(0x32, FN1UENetCap),
	}
	reg(PDEMM, AttachRequest, append([]field{half(FAttachType), half(FNASKSI), lv(FEPSMobileID), lv(FUENetCap), lve(FESMContainer)}, attachOpt...)...)
	acceptOpt := []field{
		tlv(0x50, FGUTI), tv(0x13, FLAI, 6), tlv(0x23, FMSIdentity), tv(0x53, FEMMCause, 2), tv(0x17, FT3402, 2),
		tv(0x59, FT3423, 2), tlv(0x4a, FEquivPLMNs), tlv(0x34, FEmergencyNumList), tlv(0x64, FEPSNetFeatSupport),
		tv1(0xf0, FAddUpdateResult), tlv(0x5e, FT3412Ext), tlv(0x6a, FT3324), tlv(0x6e, FEDRX), tlv(0x65, FDCNID),
		tv1(0xe0, FSMSServicesStatus), tv1(0xd0, FNon3GPPPolicy), tlv(0x6b, FT3448), tv1(0xc0, FNetworkPolicy),
		tlv(0x6c, FT3447), tlve(0x7a, FExtEmergencyNumList), tlve(0x7c, FCipheringKeyData),
	}
	reg(PDEMM, AttachAccept, append([]field{half(FAttachResult), half(FSpare), v(FT3412, 1), lv(FTAIList), lve(FESMContainer)}, acceptOpt...)...)
	reg(PDEMM, AttachComplete, lve(FESMContainer))
	reg(PDEMM, AttachReject, v(FEMMCause, 1), tlve(0x78, FESMContainer), tlv(0x5f, FT3346), tlv(0x16, FT3402), tv1(0xa0, FExtEMMCause))
	specs[specKey{PDEMM, DetachRequest, false}] = []field{half(FDetachType), half(FNASKSI), lv(FEPSMobileID)}
	specs[specKey{PDEMM, DetachRequest, true}] = []field{half(FDetachType), half(FSpare), tv(0x53, FEMMCause, 2)}
	reg(PDEMM, DetachAccept)
	reg(PDEMM, TAURequest, half(FUpdateType), half(FNASKSI), lv(FOldGUTI),
		tv1(0xb0, FNonCurrentKSI), tv1(0x80, FGPRSCKSN), tv(0x19, FOldPTMSISig, 4), tlv(0x50, FAdditionalGUTI),
		tv(0x55, FNonceUE, 5), tlv(0x58, FUENetCap), tv(0x52, FLastVisitedTAI, 6), tv(0x5c, FDRX, 3),
		tv1(0xa0, FUERadioCapUpdNeeded), tlv(0x57, FEPSBearerCtxStatus), tlv(0x31, FMSNetCap), tv(0x13, FOldLAI, 6),
		tv1(0x90, FTMSIStatus), tlv(0x11, FMSClassmark2), tlv(0x20, FMSClassmark3), tlv(0x40, FSupportedCodecs),
		tv1(0xf0, FAdditionalUpdType), tlv(0x5d, FVoiceDomainPref), tv1(0xe0, FOldGUTIType), tv1(0xd0, FDeviceProperties),
		tv1(0xc0, FMSNetFeatSupport), tlv(0x10, FTMSINRI), tlv(0x6a, FT3324), tlv(0x5e, FT3412Ext), tlv(0x6e, FEDRX),
		tlv(0x6f, FUEAddSecCap), tlv(0x6d, FUEStatus), tv(0x17, FAddInfoReq, 2), tlv(0x32, FN1UENetCap))
	reg(PDEMM, TAUAccept, half(FUpdateResult), half(FSpare),
		tv(0x5a, FT3412, 2), tlv(0x50, FGUTI), tlv(0x54, FTAIList), tlv(0x57, FEPSBearerCtxStatus), tv(0x13, FLAI, 6),
		tlv(0x23, FMSIdentity), tv(0x53, FEMMCause, 2), tv(0x17, FT3402, 2), tv(0x59, FT3423, 2), tlv(0x4a, FEquivPLMNs),
		tlv(0x34, FEmergencyNumList), tlv(0x64, FEPSNetFeatSupport), tv1(0xf0, FAddUpdateResult), tlv(0x5e, FT3412Ext),
		tlv(0x6a, FT3324), tlv(0x6e, FEDRX), tlv(0x68, FHdrCompStatus), tlv(0x65, FDCNID), tv1(0xe0, FSMSServicesStatus),
		tv1(0xd0, FNon3GPPPolicy), tlv(0x6b, FT3448), tv1(0xc0, FNetworkPolicy), tlv(0x6c, FT3447),
		tlve(0x7a, FExtEmergencyNumList), tlve(0x7c, FCipheringKeyData))
	reg(PDEMM, TAUComplete)
	reg(PDEMM, TAUReject, v(FEMMCause, 1), tlv(0x5f, FT3346), tv1(0xa0, FExtEMMCause))
	reg(PDEMM, ExtServiceRequest, half(FServiceType), half(FNASKSI), lv(FMTMSI), tv1(0xb0, FCSFBResponse),
		tlv(0x57, FEPSBearerCtxStatus), tv1(0xd0, FDeviceProperties))
	reg(PDEMM, ServiceReject, v(FEMMCause, 1), tv(0x5b, FT3442, 2), tlv(0x5f, FT3346), tlv(0x6b, FT3448))
	reg(PDEMM, GUTIReallocCommand, lv(FGUTI), tlv(0x54, FTAIList), tlv(0x65, FDCNID))
	reg(PDEMM, GUTIReallocComplete)
	reg(PDEMM, AuthRequest, half(FNASKSI), half(FSpare), v(FRAND, 16), lv(FAUTN))
	reg(PDEMM, AuthResponse, lv(FRES))
	reg(PDEMM, AuthReject, tlv(0x5f, FT3346))
	reg(PDEMM, AuthFailure, v(FEMMCause, 1), tlv(0x30, FAUTS))
	reg(PDEMM, IdentityRequest, half(FIDType), half(FSpare))
	reg(PDEMM, IdentityResponse, lv(FMobileID))
	reg(PDEMM, SecurityModeCommand, v(FSelectedAlgs, 1), half(FNASKSI), half(FSpare), lv(FReplayedUESecCap),
		tv1(0xc0, FIMEISVRequest), tv(0x55, FReplayedNonceUE, 5), tv(0x56, FNonceMME, 5), tlv(0x4f, FHashMME),
		tlv(0x6f, FReplayedUEAddSec))
	reg(PDEMM, SecurityModeComplete, tlv(0x23, FIMEISV), tlve(0x79, FReplayedNASMsg))
	reg(PDEMM, SecurityModeReject, v(FEMMCause, 1))
	reg(PDEMM, EMMStatus, v(FEMMCause, 1))
	reg(PDEMM, EMMInformation, tlv(0x43, FFullName), tlv(0x45, FShortName), tv(0x46, FLocalTZ, 2),
		tv(0x47, FUTCAndTZ, 8), tlv(0x49, FDST))
	reg(PDEMM, CPServiceRequest, half(FCPServiceType), half(FNASKSI), tlve(0x78, FESMContainer),
		tlv(0x67, FNASContainer), tlv(0x57, FEPSBearerCtxStatus), tv1(0xd0, FDeviceProperties))
	reg(PDEMM, ServiceAccept, tlv(0x57, FEPSBearerCtxStatus), tlv(0x6b, FT3448))
	reg(PDEMM, DLNASTransport, lv(FNASContainer))
	reg(PDEMM, ULNASTransport, lv(FNASContainer))
	reg(PDEMM, DLGenericNASTransport, v(FGenericType, 1), lve(FGenericContainer), tlv(0x65, FAdditionalInfo))
	reg(PDEMM, ULGenericNASTransport, v(FGenericType, 1), lve(FGenericContainer), tlv(0x65, FAdditionalInfo))
	reg(PDEMM, CSServiceNotification, v(FPagingIdentity, 1), tlv(0x60, FCLI), tv(0x61, FSSCode, 2),
		tv(0x62, FLCSIndicator, 2), tlv(0x63, FLCSClientID))

	pco := []field{tlv(0x27, FPCO), tlve(0x7b, FEPCO)}
	reg(PDESM, ActDefaultBearerReq, lv(FEPSQoS), lv(FAPN), lv(FPDNAddress),
		tlv(0x5d, FTI), tlv(0x30, FNegQoS), tv(0x32, FLLCSAPI, 2), tv1(0x80, FRadioPriority), tlv(0x34, FPFI),
		tlv(0x5e, FAPNAMBR), tv(0x58, FESMCause, 2), tlv(0x27, FPCO), tv1(0xb0, FConnectivityType),
		tv1(0xc0, FWLANOffload), tlv(0x33, FNBIFOM), tlv(0x66, FHdrComp), tv1(0x90, FCPOnly), tlve(0x7b, FEPCO),
		tlv(0x6e, FServingPLMNRate), tlv(0x5f, FExtAPNAMBR))
	reg(PDESM, ESMDummyMessage)
	reg(PDESM, ESMDataTransport, lve(FUserData), tv1(0xf0, FReleaseAssist))
	reg(PDESM, ActDefaultBearerAcc, pco...)
	reg(PDESM, ActDefaultBearerRej, append([]field{v(FESMCause, 1)}, pco...)...)
	reg(PDESM, ActDedicatedBearerReq, half(FLinkedEBI), half(FSpare), lv(FEPSQoS), lv(FTFT),
		tlv(0x5d, FTI), tlv(0x30, FNegQoS), tv(0x32, FLLCSAPI, 2), tv1(0x80, FRadioPriority), tlv(0x34, FPFI),
		tlv(0x27, FPCO), tv1(0xc0, FWLANOffload), tlv(0x33, FNBIFOM), tlve(0x7b, FEPCO), tlv(0x5c, FExtEPSQoS))
	reg(PDESM, ActDedicatedBearerAcc, tlv(0x27, FPCO), tlv(0x33, FNBIFOM), tlve(0x7b, FEPCO))
	reg(PDESM, ActDedicatedBearerRej, v(FESMCause, 1), tlv(0x27, FPCO), tlv(0x33, FNBIFOM), tlve(0x7b, FEPCO))
	reg(PDESM, ModifyBearerReq, tlv(0x5b, FNewEPSQoS), tlv(0x36, FTFT), tlv(0x30, FNegQoS), tv(0x32, FLLCSAPI, 2),
		tv1(0x80, FRadioPriority), tlv(0x34, FPFI), tlv(0x5e, FAPNAMBR), tlv(0x27, FPCO), tv1(0xc0, FWLANOffload),
		tlv(0x33, FNBIFOM), tlv(0x66, FHdrComp), tlve(0x7b, FEPCO), tlv(0x5f, FExtAPNAMBR), tlv(0x5c, FExtEPSQoS))
	reg(PDESM, ModifyBearerAcc, tlv(0x27, FPCO), tlv(0x33, FNBIFOM), tlve(0x7b, FEPCO))
	reg(PDESM, ModifyBearerRej, v(FESMCause, 1), tlv(0x27, FPCO), tlv(0x33, FNBIFOM), tlve(0x7b, FEPCO))
	reg(PDESM, DeactBearerReq, v(FESMCause, 1), tlv(0x27, FPCO), tlv(0x37, FT3396), tv1(0xc0, FWLANOffload),
		tlv(0x33, FNBIFOM), tlve(0x7b, FEPCO))
	reg(PDESM, DeactBearerAcc, pco...)
	reg(PDESM, PDNConnectivityReq, half(FRequestType), half(FPDNType), tv1(0xd0, FESMInfoFlag), tlv(0x28, FAPN),
		tlv(0x27, FPCO), tv1(0xc0, FDeviceProperties), tlv(0x33, FNBIFOM), tlv(0x66, FHdrComp), tlve(0x7b, FEPCO))
	reg(PDESM, PDNConnectivityRej, v(FESMCause, 1), tlv(0x27, FPCO), tlv(0x37, FBackoffTimer),
		tlv(0x6b, FReattemptInd), tlv(0x33, FNBIFOM), tlve(0x7b, FEPCO))
	reg(PDESM, PDNDisconnectReq, half(FLinkedEBI), half(FSpare), tlv(0x27, FPCO), tlve(0x7b, FEPCO))
	reg(PDESM, PDNDisconnectRej, v(FESMCause, 1), tlv(0x27, FPCO), tlve(0x7b, FEPCO))
	reg(PDESM, BearerResAllocReq, half(FLinkedEBI), half(FSpare), lv(FTFA), lv(FRequiredQoS),
		tlv(0x27, FPCO), tv1(0xc0, FDeviceProperties), tlv(0x33, FNBIFOM), tlve(0x7b, FEPCO), tlv(0x5c, FExtEPSQoS))
	reg(PDESM, BearerResAllocRej, v(FESMCause, 1), tlv(0x27, FPCO), tlv(0x37, FBackoffTimer),
		tlv(0x6b, FReattemptInd), tlv(0x33, FNBIFOM), tlve(0x7b, FEPCO))
	reg(PDESM, BearerResModReq, half(FEBIForPF), half(FSpare), lv(FTFA), tlv(0x5b, FRequiredQoS),
		tv(0x58, FESMCause, 2), tlv(0x27, FPCO), tv1(0xc0, FDeviceProperties), tlv(0x33, FNBIFOM),
		tlv(0x66, FHdrComp), tlve(0x7b, FEPCO), tlv(0x5c, FExtEPSQoS))
	reg(PDESM, BearerResModRej, v(FESMCause, 1), tlv(0x27, FPCO), tlv(0x37, FBackoffTimer),
		tlv(0x6b, FReattemptInd), tlv(0x33, FNBIFOM), tlve(0x7b, FEPCO))
	reg(PDESM, ESMInfoRequest)
	reg(PDESM, ESMInfoResponse, tlv(0x28, FAPN), tlv(0x27, FPCO), tlve(0x7b, FEPCO))
	reg(PDESM, ESMNotification, lv(FNotificationInd))
	reg(PDESM, ESMStatus, v(FESMCause, 1))
}

// Message is a decoded plain NAS message. Mandatory and optional IE values
// are held in F by field name; half-octet and type-1 values are one octet.
type Message struct {
	PD   uint8
	EBI  uint8 // ESM only
	PTI  uint8 // ESM only
	Type uint8
	F    map[string][]byte

	// Short-format SERVICE REQUEST fields (Type == ServiceRequestShort).
	KSISeq   uint8
	ShortMAC uint16
}

// NewEMM starts an EMM message.
func NewEMM(typ uint8) *Message { return &Message{PD: PDEMM, Type: typ, F: map[string][]byte{}} }

// NewESM starts an ESM message.
func NewESM(typ, ebi, pti uint8) *Message {
	return &Message{PD: PDESM, Type: typ, EBI: ebi, PTI: pti, F: map[string][]byte{}}
}

// Set stores a field value and returns the message for chaining.
func (m *Message) Set(name string, b []byte) *Message {
	if b != nil {
		m.F[name] = b
	}
	return m
}

// SetU8 stores a one-octet (or half-octet) field.
func (m *Message) SetU8(name string, v uint8) *Message { m.F[name] = []byte{v}; return m }

// Get returns a field value (nil if absent).
func (m *Message) Get(name string) []byte { return m.F[name] }

// Has reports whether a field is present.
func (m *Message) Has(name string) bool { _, ok := m.F[name]; return ok }

// U8 returns the first octet of a field.
func (m *Message) U8(name string) (uint8, bool) {
	b := m.F[name]
	if len(b) == 0 {
		return 0, false
	}
	return b[0], true
}

// Name returns a readable message name.
func (m *Message) Name() string { return MsgName(m.PD, m.Type) }

var names = map[uint8]string{
	AttachRequest: "AttachRequest", AttachAccept: "AttachAccept", AttachComplete: "AttachComplete",
	AttachReject: "AttachReject", DetachRequest: "DetachRequest", DetachAccept: "DetachAccept",
	TAURequest: "TAURequest", TAUAccept: "TAUAccept", TAUComplete: "TAUComplete", TAUReject: "TAUReject",
	ExtServiceRequest: "ExtendedServiceRequest", ServiceReject: "ServiceReject",
	GUTIReallocCommand: "GUTIReallocationCommand", GUTIReallocComplete: "GUTIReallocationComplete",
	AuthRequest: "AuthenticationRequest", AuthResponse: "AuthenticationResponse", AuthReject: "AuthenticationReject",
	AuthFailure: "AuthenticationFailure", IdentityRequest: "IdentityRequest", IdentityResponse: "IdentityResponse",
	SecurityModeCommand: "SecurityModeCommand", SecurityModeComplete: "SecurityModeComplete",
	SecurityModeReject: "SecurityModeReject", EMMStatus: "EMMStatus", EMMInformation: "EMMInformation",
	DLNASTransport: "DownlinkNASTransport", ULNASTransport: "UplinkNASTransport",
	DLGenericNASTransport: "DownlinkGenericNASTransport", ULGenericNASTransport: "UplinkGenericNASTransport",
	CSServiceNotification: "CSServiceNotification", ServiceRequestShort: "ServiceRequest",
	CPServiceRequest: "ControlPlaneServiceRequest", ServiceAccept: "ServiceAccept",
	ESMDummyMessage: "ESMDummyMessage", ESMDataTransport: "ESMDataTransport",
	ActDefaultBearerReq: "ActivateDefaultEPSBearerContextRequest", ActDefaultBearerAcc: "ActivateDefaultEPSBearerContextAccept",
	ActDefaultBearerRej: "ActivateDefaultEPSBearerContextReject", ActDedicatedBearerReq: "ActivateDedicatedEPSBearerContextRequest",
	ActDedicatedBearerAcc: "ActivateDedicatedEPSBearerContextAccept", ActDedicatedBearerRej: "ActivateDedicatedEPSBearerContextReject",
	ModifyBearerReq: "ModifyEPSBearerContextRequest", ModifyBearerAcc: "ModifyEPSBearerContextAccept",
	ModifyBearerRej: "ModifyEPSBearerContextReject", DeactBearerReq: "DeactivateEPSBearerContextRequest",
	DeactBearerAcc: "DeactivateEPSBearerContextAccept", PDNConnectivityReq: "PDNConnectivityRequest",
	PDNConnectivityRej: "PDNConnectivityReject", PDNDisconnectReq: "PDNDisconnectRequest", PDNDisconnectRej: "PDNDisconnectReject",
	BearerResAllocReq: "BearerResourceAllocationRequest", BearerResAllocRej: "BearerResourceAllocationReject",
	BearerResModReq: "BearerResourceModificationRequest", BearerResModRej: "BearerResourceModificationReject",
	ESMInfoRequest: "ESMInformationRequest", ESMInfoResponse: "ESMInformationResponse",
	ESMNotification: "Notification", ESMStatus: "ESMStatus",
}

// MsgName returns a readable name for a message type.
func MsgName(pd, typ uint8) string {
	if n, ok := names[typ]; ok {
		return n
	}
	return fmt.Sprintf("NAS(pd=%d,type=%#x)", pd, typ)
}

// Encode serialises a plain NAS message. dl selects the downlink form of
// DETACH REQUEST.
func (m *Message) Encode(dl bool) ([]byte, error) {
	if m.Type == ServiceRequestShort {
		return []byte{SHTServiceRequest<<4 | PDEMM, m.KSISeq, byte(m.ShortMAC >> 8), byte(m.ShortMAC)}, nil
	}
	spec, ok := specs[specKey{m.PD, m.Type, dl}]
	if !ok {
		return nil, fmt.Errorf("nas: no spec for %s", m.Name())
	}
	var out []byte
	if m.PD == PDESM {
		out = []byte{m.EBI<<4 | PDESM, m.PTI, m.Type}
	} else {
		out = []byte{PDEMM, m.Type}
	}
	var pending int = -1
	for _, f := range spec {
		val, present := m.F[f.name]
		switch f.kind {
		case fHalf:
			nb := byte(0)
			if len(val) > 0 {
				nb = val[0] & 0x0f
			}
			if pending < 0 {
				pending = int(nb)
			} else {
				out = append(out, byte(pending)|nb<<4)
				pending = -1
			}
		case fV:
			b := make([]byte, f.n)
			copy(b, val)
			out = append(out, b...)
		case fLV:
			if len(val) > 255 {
				return nil, fmt.Errorf("nas: %s too long", f.name)
			}
			out = append(out, byte(len(val)))
			out = append(out, val...)
		case fLVE:
			out = append(out, byte(len(val)>>8), byte(len(val)))
			out = append(out, val...)
		case oTV1:
			if present && len(val) > 0 {
				out = append(out, f.iei&0xf0|val[0]&0x0f)
			}
		case oTV:
			if present {
				b := make([]byte, f.n-1)
				copy(b, val)
				out = append(out, f.iei)
				out = append(out, b...)
			}
		case oTLV:
			if present {
				if len(val) > 255 {
					return nil, fmt.Errorf("nas: %s too long", f.name)
				}
				out = append(out, f.iei, byte(len(val)))
				out = append(out, val...)
			}
		case oTLVE:
			if present {
				out = append(out, f.iei, byte(len(val)>>8), byte(len(val)))
				out = append(out, val...)
			}
		}
	}
	if pending >= 0 {
		out = append(out, byte(pending))
	}
	return out, nil
}

// MustEncode is Encode for messages built by this package's callers; it
// panics on a programming error.
func (m *Message) MustEncode(dl bool) []byte {
	b, err := m.Encode(dl)
	if err != nil {
		panic(err)
	}
	return b
}

// ErrTruncated reports a short NAS message.
var ErrTruncated = errors.New("nas: message truncated")

// Decode parses a plain NAS message (security header type 0, or the
// short-format SERVICE REQUEST). dl selects the downlink DETACH REQUEST form.
func Decode(b []byte, dl bool) (*Message, error) {
	if len(b) < 2 {
		return nil, ErrTruncated
	}
	pd := b[0] & 0x0f
	m := &Message{PD: pd, F: map[string][]byte{}}
	off := 0
	switch pd {
	case PDEMM:
		sht := b[0] >> 4
		if sht == SHTServiceRequest {
			if len(b) < 4 {
				return nil, ErrTruncated
			}
			m.Type = ServiceRequestShort
			m.KSISeq = b[1]
			m.ShortMAC = binary.BigEndian.Uint16(b[2:4])
			return m, nil
		}
		if sht != SHTPlain {
			return nil, fmt.Errorf("nas: security protected message (sht=%d) passed to Decode", sht)
		}
		m.Type = b[1]
		off = 2
	case PDESM:
		if len(b) < 3 {
			return nil, ErrTruncated
		}
		m.EBI = b[0] >> 4
		m.PTI = b[1]
		m.Type = b[2]
		off = 3
	default:
		return nil, fmt.Errorf("nas: unsupported protocol discriminator %d", pd)
	}
	spec, ok := specs[specKey{pd, m.Type, dl}]
	if !ok {
		return m, fmt.Errorf("nas: unknown message type %#x", m.Type)
	}
	optional := map[uint8]field{}
	halfHigh := false
	for _, f := range spec {
		switch f.kind {
		case fHalf:
			if off >= len(b) {
				return m, ErrTruncated
			}
			if !halfHigh {
				m.F[f.name] = []byte{b[off] & 0x0f}
				halfHigh = true
			} else {
				m.F[f.name] = []byte{b[off] >> 4}
				halfHigh = false
				off++
			}
		case fV:
			if off+f.n > len(b) {
				return m, ErrTruncated
			}
			m.F[f.name] = append([]byte(nil), b[off:off+f.n]...)
			off += f.n
		case fLV:
			if off >= len(b) || off+1+int(b[off]) > len(b) {
				return m, ErrTruncated
			}
			l := int(b[off])
			m.F[f.name] = append([]byte(nil), b[off+1:off+1+l]...)
			off += 1 + l
		case fLVE:
			if off+2 > len(b) {
				return m, ErrTruncated
			}
			l := int(binary.BigEndian.Uint16(b[off:]))
			if off+2+l > len(b) {
				return m, ErrTruncated
			}
			m.F[f.name] = append([]byte(nil), b[off+2:off+2+l]...)
			off += 2 + l
		default:
			key := f.iei
			if f.kind == oTV1 {
				key &= 0xf0
			}
			optional[key] = f
		}
	}
	if halfHigh {
		off++
	}
	for off < len(b) {
		iei := b[off]
		if iei&0x80 != 0 {
			if f, ok := optional[iei&0xf0]; ok && f.kind == oTV1 {
				m.F[f.name] = []byte{iei & 0x0f}
				off++
				continue
			}
			if f, ok := optional[iei]; ok && f.kind == oTV {
				if off+f.n > len(b) {
					return m, ErrTruncated
				}
				m.F[f.name] = append([]byte(nil), b[off+1:off+f.n]...)
				off += f.n
				continue
			}
			// unknown type 1 IE: skip one octet
			off++
			continue
		}
		f, known := optional[iei]
		kind := oTLV
		if known {
			kind = f.kind
		} else if iei >= 0x70 && iei <= 0x7f {
			kind = oTLVE
		}
		name := f.name
		if !known {
			name = fmt.Sprintf("IEI_%02X", iei)
		}
		switch kind {
		case oTV:
			if off+f.n > len(b) {
				return m, ErrTruncated
			}
			m.F[name] = append([]byte(nil), b[off+1:off+f.n]...)
			off += f.n
		case oTLV:
			if off+2 > len(b) || off+2+int(b[off+1]) > len(b) {
				return m, ErrTruncated
			}
			l := int(b[off+1])
			m.F[name] = append([]byte(nil), b[off+2:off+2+l]...)
			off += 2 + l
		case oTLVE:
			if off+3 > len(b) {
				return m, ErrTruncated
			}
			l := int(binary.BigEndian.Uint16(b[off+1:]))
			if off+3+l > len(b) {
				return m, ErrTruncated
			}
			m.F[name] = append([]byte(nil), b[off+3:off+3+l]...)
			off += 3 + l
		default:
			return m, fmt.Errorf("nas: bad IEI %#x", iei)
		}
	}
	return m, nil
}
