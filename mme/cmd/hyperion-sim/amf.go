package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/nas"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
	"lodestarnetworks.co.uk/mme/internal/sec"
)

// amfStub is a minimal 5G core AMF speaking N26 (GTPv2-C) towards the MME,
// with UEs registered in "5GS" whose mapped EPS security context it holds.
type amfStub struct {
	conn   *gtpv2.Conn
	ip     net.IP
	region uint8
	set    uint16
	pgw    net.IP
	log    *slog.Logger
	teid   atomic.Uint32

	mu      sync.Mutex
	ues     map[uint32]*amfUE // by 5G-TMSI (the mapped GUTI's M-TMSI)
	got     chan *gtpv2.Message
	relocIn map[uint32]*gtpv2.Message // Forward Relocation Requests from the MME, by our TEID
}

type amfUE struct {
	ue   *ueSim
	pdn  *gtpv2.PDNConnection
	teid uint32
}

func newAMF(addr string, region uint8, set uint16, pgw net.IP, log *slog.Logger) (*amfStub, error) {
	a := &amfStub{region: region, set: set, pgw: pgw, log: log, ues: map[uint32]*amfUE{},
		got: make(chan *gtpv2.Message, 16), relocIn: map[uint32]*gtpv2.Message{}}
	a.teid.Store(0xa0000)
	c, err := gtpv2.Listen(addr, 1, a.handle, log)
	if err != nil {
		return nil, err
	}
	a.conn, a.ip = c, c.LocalAddr().IP
	return a, nil
}

func (a *amfStub) serve(ctx context.Context) { a.conn.Serve(ctx) }

// mappedGUTI is the EPS GUTI a UE derives from its 5G-GUTI (TS 23.003 2.8.2.2).
func (a *amfStub) mappedGUTI(plmn ident.PLMN, pointer uint8, tmsi uint32) ident.GUTI {
	return ident.GUTI{GUMMEI: ident.GUMMEI{PLMN: plmn, MMEGI: uint16(a.region)<<8 | a.set>>2,
		MMEC: uint8(a.set&3)<<6 | pointer&0x3f}, MTMSI: tmsi}
}

var ueNetCap5G = []byte{0xf0, 0xf0, 0xc0, 0x40, 0x00, 0x00, 0x30} // EEA/EIA0-3, N1 mode, DCNR

// register5G gives a simulated UE a 5GS registration: a mapped EPS security
// context (as derived from K_AMF on both sides) and a PDU session anchored
// at the SMF+PGW-C, which the stub exports as a PDN connection.
func (a *amfStub) register5G(u *ueSim, plmn ident.PLMN, n int) {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	u.kasme = k
	u.sec = &nas.SecurityContext{KSI: 2, KASME: k, IntAlg: 2, EncAlg: 0} // EEA0 so captures stay readable, as in the lab MME config
	u.sec.DeriveKeys()
	u.sec.Active = true
	u.netCap = ueNetCap5G
	u.guti = a.mappedGUTI(plmn, 5, 0x5000000|uint32(n))
	u.ip = net.IPv4(10, 46, 0, byte(n))
	u.pdnEBI = 5
	pgwU := gtpv2.FTEID{Interface: gtpv2.IfS5S8PGWU, TEID: 0x190000 + uint32(n), IPv4: a.pgw}
	pdn := &gtpv2.PDNConnection{APN: "internet", IPv4: u.ip, LinkedEBI: 5, PDNType: gtpv2.PDNIPv4,
		PGWC:    gtpv2.FTEID{Interface: gtpv2.IfS5S8PGWC, TEID: 0x9100 + uint32(n), IPv4: a.pgw},
		Bearers: []gtpv2.BearerContext{{EBI: 5, QoS: gtpv2.BearerQoS{QCI: 9, PL: 8, PCI: true, PVI: true}, PGWU: &pgwU}},
		AMBRUL:  50000, AMBRDL: 100000}
	a.mu.Lock()
	a.ues[u.guti.MTMSI] = &amfUE{ue: u, pdn: pdn, teid: a.teid.Add(1)}
	a.mu.Unlock()
}

func (a *amfStub) fteid(teid uint32) *gtpv2.IE {
	return gtpv2.FTEID{Interface: 40, TEID: teid, IPv4: a.ip}.IE(0) // N26 AMF GTP-C interface
}

func (a *amfStub) mmContext(u *ueSim, ulCount uint32) *gtpv2.MMContext {
	return &gtpv2.MMContext{KSI: u.sec.KSI, IntAlg: u.sec.IntAlg, EncAlg: u.sec.EncAlg, DLCount: u.sec.DLCount,
		ULCount: ulCount, KASME: u.kasme, UENetCap: u.netCap, SubAMBRUL: 50000, SubAMBRDL: 100000,
		MEI: ident.EncodeTBCD(u.imeisv)}
}

func (a *amfStub) handle(peer *net.UDPAddr, req *gtpv2.Message) *gtpv2.Message {
	select {
	case a.got <- req:
	default:
	}
	switch req.Type {
	case gtpv2.ContextRequest: // 5GS -> EPS idle mobility: the MME fetches the UE
		g, err := gtpv2.ParseGUTI(req.Find(gtpv2.IEGUTI, 0))
		sender, err2 := gtpv2.ParseFTEID(req.Find(gtpv2.IEFTEID, 0))
		a.mu.Lock()
		au := a.ues[g.MTMSI]
		a.mu.Unlock()
		if err != nil || err2 != nil || au == nil {
			return gtpv2.New(gtpv2.ContextResponse, sender.TEID, true, gtpv2.Cause(gtpv2.CauseContextNotFound))
		}
		u := au.ue
		rsp := gtpv2.New(gtpv2.ContextResponse, sender.TEID, true, gtpv2.Cause(gtpv2.CauseAccepted), gtpv2.IMSI(u.imsi),
			a.mmContext(u, u.sec.ULCount-1).IE(0), au.pdn.IE(0), a.fteid(au.teid))
		go func() {
			ack, err := a.conn.ReplyAwaitAck(context.Background(), peer, req, rsp)
			if err == nil {
				select {
				case a.got <- ack:
				default:
				}
			}
		}()
		return nil
	case gtpv2.ForwardRelocationRequest: // EPS -> 5GS handover
		sender, _ := gtpv2.ParseFTEID(req.Find(gtpv2.IEFTEID, 0))
		teid := a.teid.Add(1)
		a.mu.Lock()
		a.relocIn[teid] = req
		a.mu.Unlock()
		rsp := gtpv2.New(gtpv2.ForwardRelocationResponse, sender.TEID, true, gtpv2.Cause(gtpv2.CauseAccepted), a.fteid(teid))
		for _, ie := range req.FindAll(gtpv2.IEPDNConnection, 0) {
			if pc, err := gtpv2.ParsePDNConnection(ie); err == nil {
				for _, b := range pc.Bearers {
					rsp.Add(gtpv2.Grouped(gtpv2.IEBearerContext, 0, gtpv2.EBI(0, b.EBI),
						gtpv2.FTEID{Interface: gtpv2.IfENBDLForwarding, TEID: 0x77000 + uint32(b.EBI), IPv4: net.IPv4(127, 0, 1, 66)}.IE(0)))
				}
			}
		}
		return rsp.Add(gtpv2.FContainer(0, gtpv2.ContainerEUTRAN, targetToSourceContainer()))
	case gtpv2.ForwardAccessContextNotification:
		return gtpv2.New(gtpv2.ForwardAccessContextAck, 0, true, gtpv2.Cause(gtpv2.CauseAccepted))
	case gtpv2.ForwardRelocationCompleteNotification:
		return gtpv2.New(gtpv2.ForwardRelocationCompleteAck, 0, true, gtpv2.Cause(gtpv2.CauseAccepted))
	case gtpv2.RelocationCancelRequest:
		return gtpv2.New(gtpv2.RelocationCancelResponse, 0, true, gtpv2.Cause(gtpv2.CauseAccepted))
	}
	return nil
}

// await returns the next N26 message of the given type the stub received.
func (a *amfStub) await(typ uint8, d time.Duration) (*gtpv2.Message, error) {
	deadline := time.After(d)
	for {
		select {
		case m := <-a.got:
			if m.Type == typ {
				return m, nil
			}
		case <-deadline:
			return nil, fmt.Errorf("AMF stub did not receive %s", gtpv2.MsgName(typ))
		}
	}
}

// fetchContext is EPS -> 5GS idle mobility: the AMF asks the MME for the
// UE's context with the TAU request the UE embedded in its registration.
func (a *amfStub) fetchContext(ctx context.Context, mme *net.UDPAddr, u *ueSim) (*gtpv2.Message, error) {
	tau := nas.NewEMM(nas.TAURequest).SetU8(nas.FUpdateType, 0).SetU8(nas.FNASKSI, u.sec.KSI).
		Set(nas.FOldGUTI, nas.EncodeEPSMobileIDGUTI(u.guti)).Set(nas.FUENetCap, ueNetCap)
	pdu, err := u.sec.Seal(tau.MustEncode(false), nas.SHTIntegrity, sec.Uplink)
	if err != nil {
		return nil, err
	}
	teid := a.teid.Add(1)
	rsp, err := a.conn.Request(ctx, mme, gtpv2.New(gtpv2.ContextRequest, 0, true, gtpv2.GUTI(u.guti),
		gtpv2.CompleteRequest(gtpv2.CompleteTAURequest, pdu), a.fteid(teid), gtpv2.U8IE(gtpv2.IERATType, 0, 10)))
	if err != nil {
		return nil, err
	}
	if c := rsp.Find(gtpv2.IECause, 0).U8(); c != gtpv2.CauseAccepted {
		return rsp, fmt.Errorf("context response cause %d", c)
	}
	sender, err := gtpv2.ParseFTEID(rsp.Find(gtpv2.IEFTEID, 0))
	if err != nil {
		return rsp, errors.New("context response without sender F-TEID")
	}
	a.conn.Acknowledge(mme, rsp, gtpv2.New(gtpv2.ContextAcknowledge, sender.TEID, true, gtpv2.Cause(gtpv2.CauseAccepted)))
	return rsp, nil
}

// completeHandover tells the MME the UE arrived in 5GS (Forward Relocation
// Complete Notification) for the relocation request received on our TEID.
func (a *amfStub) completeHandover(ctx context.Context, mme *net.UDPAddr) error {
	a.mu.Lock()
	var req *gtpv2.Message
	for _, r := range a.relocIn {
		req = r
	}
	a.relocIn = map[uint32]*gtpv2.Message{}
	a.mu.Unlock()
	if req == nil {
		return errors.New("no relocation in progress")
	}
	sender, _ := gtpv2.ParseFTEID(req.Find(gtpv2.IEFTEID, 0))
	rsp, err := a.conn.Request(ctx, mme, gtpv2.New(gtpv2.ForwardRelocationCompleteNotification, sender.TEID, true))
	if err != nil {
		return err
	}
	if c := rsp.Find(gtpv2.IECause, 0).U8(); c != gtpv2.CauseAccepted {
		return fmt.Errorf("forward relocation complete acknowledge cause %d", c)
	}
	return nil
}

// relocateToEPS starts a 5GS -> EPS handover of a registered UE towards an
// eNB: it sends Forward Relocation Request with the UE context and returns
// the MME's response.
func (a *amfStub) relocateToEPS(ctx context.Context, mme *net.UDPAddr, u *ueSim, target *enbSim, nh []byte, ncc uint8) (*gtpv2.Message, error) {
	a.mu.Lock()
	au := a.ues[u.guti.MTMSI]
	a.mu.Unlock()
	if au == nil {
		return nil, errors.New("UE not registered at the AMF stub")
	}
	mm := a.mmContext(u, u.sec.ULCount)
	mm.NH, mm.NCC = nh, ncc
	tid := gtpv2.TargetID{Type: gtpv2.TargetMacroENB, PLMN: target.id.PLMN, ID: target.id.ID, TAC: uint32(target.tai.TAC)}
	req := gtpv2.New(gtpv2.ForwardRelocationRequest, 0, true, gtpv2.IMSI(u.imsi), a.fteid(au.teid), au.pdn.IE(0), mm.IE(0),
		gtpv2.FContainer(0, gtpv2.ContainerEUTRAN, sourceToTargetContainer(target, target)), tid.IE(),
		gtpv2.FCause(0, gtpv2.FCauseRadioNetwork, s1ap.RNS1IntraSystemHOTriggered), gtpv2.PLMNID(0, target.id.PLMN),
		gtpv2.ServingNetwork(target.id.PLMN))
	return a.conn.Request(ctx, mme, req)
}
