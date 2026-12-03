package mme

import (
	"fmt"

	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
)

// nrSecCaps derives the S1AP NR UE security capabilities from the NAS UE
// additional security capability (5G-EA/5G-IA bits, TS 24.301 9.9.3.53),
// or nil when the UE did not report NR support.
func (u *UE) nrSecCaps() *s1ap.UESecCaps {
	c := u.nrSecCap
	if len(c) < 4 {
		return nil
	}
	return &s1ap.UESecCaps{EEA: uint16(c[0])<<9 | uint16(c[1])<<1, EIA: uint16(c[2])<<9 | uint16(c[3])<<1}
}

// Access-Restriction-Data bits (TS 29.272 7.3.31).
const (
	ardNRSecondaryRATNotAllowed uint32 = 1 << 8
	ardNRIn5GSNotAllowed        uint32 = 1 << 10
)

// nrRestricted reports whether the subscription forbids NR as a secondary
// RAT, in which case eNBs are told not to add an NR leg (EN-DC).
func (u *UE) nrRestricted() bool {
	return u.sub != nil && u.sub.AccessRestriction&ardNRSecondaryRATNotAllowed != 0
}

// onERABModificationIndication follows the eNB when it moves bearers'
// downlink endpoints, e.g. to the NR secondary node when EN-DC is set up
// (TS 23.401 5.4.7): the SGW is updated and the eNB gets a confirmation.
func (u *UE) onERABModificationIndication(e *evS1) {
	p := e.pdu
	if u.s1 == nil || e.enb != u.s1.enb {
		return
	}
	mme, enb := u.s1.mmeID, u.s1.enbID
	mod, err := s1ap.DecERABList(p.Get(s1ap.IDERABToBeModifiedListBearerModInd), s1ap.KindSetupRes)
	keep, _ := s1ap.DecERABList(p.Get(s1ap.IDERABNotToBeModifiedListBearerModInd), s1ap.KindSetupRes)
	if err != nil {
		u.m.log.Warn("undecodable E-RAB modification indication", "imsi", u.IMSI, "err", err)
		return
	}
	var bearers []*Bearer
	var ok, failed []s1ap.ERAB
	for _, list := range [][]s1ap.ERAB{mod, keep} {
		for _, r := range list {
			_, b := u.bearer(r.ID)
			if b == nil {
				failed = append(failed, s1ap.ERAB{ID: r.ID, Cause: s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNUnknownERABID}})
				continue
			}
			f := fteidFor(gtpv2.IfS1UeNB, r.TEID, ident.IPFromBytes(r.Addr))
			b.ENBU = &f
			bearers = append(bearers, b)
		}
	}
	for _, r := range mod {
		if _, b := u.bearer(r.ID); b != nil {
			ok = append(ok, s1ap.ERAB{ID: r.ID})
		}
	}
	if err := u.modifyBearers(bearers, true); err != nil {
		u.m.log.Warn("SGW update for E-RAB modification failed", "imsi", u.IMSI, "err", err)
		for _, r := range ok {
			failed = append(failed, s1ap.ERAB{ID: r.ID, Cause: s1ap.Cause{Group: s1ap.CauseTransport, Value: s1ap.TransportResourceUnavailable}})
		}
		ok = nil
	}
	u.sendS1(s1ap.ERABModificationConfirm(mme, enb, ok, failed))
	u.m.event(u.IMSI, "erab-modification", "success", fmt.Sprintf("%d bearer(s) moved, %d failed", len(ok), len(failed)))
}

// onSecondaryRATReport forwards EN-DC secondary RAT data volumes to the
// SGW/PGW for charging in a Change Notification Request (TS 23.401 5.7A).
func (u *UE) onSecondaryRATReport(e *evS1) {
	list, err := s1ap.DecSecondaryRATUsage(e.pdu.Get(s1ap.IDSecondaryRATDataUsageReportList))
	if err != nil {
		u.m.log.Warn("undecodable secondary RAT data usage report", "imsi", u.IMSI, "err", err)
		return
	}
	var ies []*gtpv2.IE
	for _, r := range list {
		rat := "nr"
		if r.Unlicensed {
			rat = "unlicensed"
		}
		for _, p := range r.Periods {
			ies = append(ies, gtpv2.SecondaryRATUsage(r.ERABID, r.Unlicensed, p.Start, p.End, p.DL, p.UL))
			u.m.met.nrData.With(rat, "dl").Add(p.DL)
			u.m.met.nrData.With(rat, "ul").Add(p.UL)
		}
	}
	if len(ies) == 0 || u.s11 == nil {
		return
	}
	tai, ecgi := u.tai, u.ecgi
	req := gtpv2.New(gtpv2.ChangeNotificationRequest, u.s11.remote, true, gtpv2.IMSI(u.IMSI),
		gtpv2.U8IE(gtpv2.IERATType, 0, gtpv2.RATTypeEUTRAN), gtpv2.ULI(&tai, &ecgi))
	req.Add(ies...)
	ctx, cancel := u.s11Context()
	defer cancel()
	rsp, err := u.m.s11Request(ctx, u.s11.sgw, req)
	if err != nil {
		u.m.log.Warn("secondary RAT usage not delivered to SGW", "imsi", u.IMSI, "err", err)
		return
	}
	if c := rsp.Find(gtpv2.IECause, 0).U8(); !gtpv2.Accepted(c) {
		u.m.log.Warn("SGW rejected secondary RAT usage report", "imsi", u.IMSI, "cause", c)
	}
}
