package mme

// Non-IP data delivery through an SCEF (TS 23.682 5.13, TS 29.128): a PDN
// connection whose APN selects SCEF-based delivery has no SGW or PGW. The
// MME opens a T6a connection for it, relays the UE's uplink data (ESM DATA
// TRANSPORT) as MO-Data and delivers MT-Data from the SCEF in NAS, paging
// an idle UE first. A UE in power saving mode is reported temporarily
// unreachable with the time it is expected back.

import (
	"context"
	"fmt"
	"time"

	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/nas"
)

// SCEF is the T6a client.
type SCEF interface {
	Connect(ctx context.Context, imsi, msisdn string, ebi uint8, apn string, d diameter.SCEFDest, release bool) error
	MOData(ctx context.Context, imsi, msisdn string, ebi uint8, d diameter.SCEFDest, data []byte) error
}

// SetSCEF installs the T6a client.
func (m *MME) SetSCEF(s SCEF) { m.scef = s }

type niddResult struct {
	code  uint32
	exp   bool
	retry time.Time
}

type evNIDD struct {
	ebi  uint8
	data []byte
	done chan niddResult
}

type niddPending struct {
	ebi  uint8
	data []byte
	done chan niddResult
}

func (d *niddPending) reply(r niddResult) {
	select {
	case d.done <- r:
	default:
	}
}

// createSCEFPDN opens a T6a connection instead of a session at an SGW.
func (u *UE) createSCEFPDN(cfg *diameter.APNConfig, name string, ebi uint8) (*PDN, uint8, error) {
	if u.m.scef == nil || !u.m.cfg.SCEF.Enabled {
		return nil, 0, &procErr{esm: nas.ESMServiceOptionNotSupported, msg: "APN " + name + " needs an SCEF (scef.enabled)"}
	}
	if !u.cpCIoT {
		return nil, 0, &procErr{esm: nas.ESMServiceOptionNotSupported, msg: "SCEF delivery needs the control plane CIoT optimisation"}
	}
	d := diameter.SCEFDest{Host: cfg.SCEFID, Realm: cfg.SCEFRealm}
	if d.Host == "" {
		d.Host = u.m.cfg.SCEF.Host
	}
	if d.Realm == "" {
		d.Realm = u.m.cfg.SCEF.Realm
	}
	ctx, cancel := u.s6aContext()
	defer cancel()
	if err := u.m.scef.Connect(ctx, u.IMSI, u.MSISDN, ebi, name, d, false); err != nil {
		u.m.event(u.IMSI, "t6a-connect", "failure", err.Error())
		return nil, 0, &procErr{esm: nas.ESMNetworkFailure, msg: "SCEF connection: " + err.Error()}
	}
	q := gtpv2.BearerQoS{QCI: uint8(cfg.QCI), PL: uint8(cfg.PriorityLevel), PCI: cfg.PreemptCap == 1, PVI: cfg.PreemptVuln == 1}
	p := &PDN{APN: name, EBI: ebi, Type: gtpv2.PDNNonIP, AMBRUL: uint32(cfg.AMBRUL / 1000), AMBRDL: uint32(cfg.AMBRDL / 1000),
		Bearers: map[uint8]*Bearer{ebi: {EBI: ebi, QoS: q}}, Created: time.Now(), SCEF: &d}
	u.pdns = append(u.pdns, p)
	u.m.met.procs.With("t6a-connect", "success").Inc()
	u.m.event(u.IMSI, "t6a-connect", "success", fmt.Sprintf("APN %s, EBI %d, SCEF %s", name, ebi, d.Host))
	return p, 0, nil
}

// scefRelease closes the T6a connection of a PDN connection.
func (u *UE) scefRelease(p *PDN) {
	scef, imsi, msisdn, d := u.m.scef, u.IMSI, u.MSISDN, *p.SCEF
	if scef == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(u.m.ctx, 5*time.Second)
		defer cancel()
		if err := scef.Connect(ctx, imsi, msisdn, p.EBI, p.APN, d, true); err != nil {
			u.m.log.Warn("T6a connection release failed", "imsi", imsi, "err", err)
		}
	}()
}

// niddUplink relays uplink non-IP data to the SCEF.
func (u *UE) niddUplink(p *PDN, data []byte) {
	scef, imsi, msisdn, d, ebi := u.m.scef, u.IMSI, u.MSISDN, *p.SCEF, p.EBI
	u.m.met.cpData.With("ul-scef").Add(uint64(len(data)))
	go func() {
		ctx, cancel := context.WithTimeout(u.m.ctx, 5*time.Second)
		defer cancel()
		if err := scef.MOData(ctx, imsi, msisdn, ebi, d, data); err != nil {
			u.m.log.Warn("T6a MO data failed", "imsi", imsi, "err", err)
		}
	}()
}

func (u *UE) scefPDN(ebi uint8) *PDN {
	for _, p := range u.pdns {
		if p.SCEF != nil && p.EBI == ebi {
			return p
		}
	}
	return nil
}

// onNIDD delivers MT data from the SCEF.
func (u *UE) onNIDD(e *evNIDD) {
	d := &niddPending{ebi: e.ebi, data: e.data, done: e.done}
	switch {
	case u.scefPDN(e.ebi) == nil:
		d.reply(niddResult{code: diameter.ErrorInvalidEPSBearer, exp: true})
	case u.emm != emmRegistered:
		d.reply(niddResult{code: diameter.ErrorUserTemporarilyUnreach, exp: true})
	case u.s1 != nil:
		u.deliverNIDD(d)
	case u.inPSM():
		d.reply(niddResult{code: diameter.ErrorUserTemporarilyUnreach, exp: true, retry: u.reachableAt()})
		u.m.event(u.IMSI, "t6a-mt", "unreachable", "UE in power saving mode")
	default:
		u.niddQueue = append(u.niddQueue, d)
		if u.paging == nil {
			u.startPaging("non-IP data", nil)
		}
	}
}

func (u *UE) deliverNIDD(d *niddPending) {
	u.sendNAS(nas.NewESM(nas.ESMDataTransport, d.ebi, 0).Set(nas.FUserData, d.data))
	u.m.met.cpData.With("dl-scef").Add(uint64(len(d.data)))
	d.reply(niddResult{code: diameter.Success})
}

// niddConnected delivers data queued while the UE was paged.
func (u *UE) niddConnected() {
	q := u.niddQueue
	u.niddQueue = nil
	for _, d := range q {
		if u.scefPDN(d.ebi) != nil {
			u.deliverNIDD(d)
		} else {
			d.reply(niddResult{code: diameter.ErrorInvalidEPSBearer, exp: true})
		}
	}
}

func (u *UE) niddPagingFailed() {
	for _, d := range u.niddQueue {
		d.reply(niddResult{code: diameter.ErrorUserTemporarilyUnreach, exp: true})
	}
	u.niddQueue = nil
}

// handleTDR serves an MT-Data-Request from an SCEF.
func (m *MME) handleTDR(id *diameter.Identity, req *diameter.Message) *diameter.Message {
	r, err := diameter.ParseTDR(req)
	if err != nil {
		return diameter.AnswerFor(id, req, diameter.AppT6a, diameter.MissingAVP, false)
	}
	u := m.ues.byIMSI(r.IMSI)
	if u == nil {
		return diameter.AnswerTDR(id, req, diameter.ErrorUserUnknown, true, time.Time{})
	}
	done := make(chan niddResult, 1)
	u.post(&evNIDD{ebi: r.EBI, data: r.Data, done: done})
	select {
	case res := <-done:
		return diameter.AnswerTDR(id, req, res.code, res.exp, res.retry)
	case <-time.After(30 * time.Second):
		return diameter.AnswerTDR(id, req, diameter.ErrorUserTemporarilyUnreach, true, time.Time{})
	}
}
