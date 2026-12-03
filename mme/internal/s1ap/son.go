package s1ap

// SON configuration transfer (TS 36.413 8.15): eNBs exchange X2 transport
// addresses through the MME, which relays the container to the target eNB.

import "lodestarnetworks.co.uk/mme/internal/aper"

// SON and overload IE identifiers.
const (
	IDSONConfigurationTransferECT    uint16 = 129
	IDSONConfigurationTransferMCT    uint16 = 130
	IDTrafficLoadReductionIndication uint16 = 161
)

// DecSONTarget decodes the target eNB of a SONConfigurationTransfer.
func DecSONTarget(b []byte) (TargetENB, error) {
	r := aper.NewReader(b)
	var e errs
	e.bit(r) // extension
	e.bit(r) // iE-Extensions
	ext, opt := e.bit(r), e.bit(r)
	t := TargetENB{ENB: e.globalENBID(r), TAI: e.tai(r)}
	e.tail(r, opt, ext)
	return t, e.err
}

// EncSONRequest encodes a SONConfigurationTransfer asking the target eNB for
// its X2 transport configuration (used by the simulator).
func EncSONRequest(target, source TargetENB) []byte {
	return enc(func(w *aper.Writer) {
		w.PutBit(false) // extension
		w.PutBit(false) // iE-Extensions
		w.PutBit(false) // TargeteNB-ID: extension
		w.PutBit(false) // iE-Extensions
		putGlobalENBID(w, target.ENB)
		putTAI(w, target.TAI)
		w.PutBit(false) // SourceeNB-ID: iE-Extensions (no extension marker)
		putGlobalENBID(w, source.ENB)
		putTAI(w, source.TAI)
		w.PutChoice(0, 2, true)     // sONInformationRequest
		w.PutEnumerated(0, 1, true) // x2TNL-Configuration-Info
	})
}

// ENBConfigurationTransfer builds an ENB CONFIGURATION TRANSFER.
func ENBConfigurationTransfer(son []byte) *PDU {
	return New(Initiating, ProcENBConfigurationTransfer, Ignore).Add(IDSONConfigurationTransferECT, Ignore, son)
}

// MMEConfigurationTransfer builds an MME CONFIGURATION TRANSFER.
func MMEConfigurationTransfer(son []byte) *PDU {
	return New(Initiating, ProcMMEConfigurationTransfer, Ignore).Add(IDSONConfigurationTransferMCT, Ignore, son)
}

// EncTrafficLoadReduction encodes TrafficLoadReductionIndication (1..99 %).
func EncTrafficLoadReduction(pct uint8) []byte {
	return enc(func(w *aper.Writer) { w.PutConstrained(int64(min(max(pct, 1), 99)), 1, 99) })
}
