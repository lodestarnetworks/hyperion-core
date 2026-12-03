package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/lcsap"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
	"lodestarnetworks.co.uk/mme/internal/sctp"
)

// Where the lab E-SMLC places UEs, and where the MME's cell table places
// the lab eNodeB (see scripts/lab.sh).
var (
	smlcFix  = lcsap.Estimate{Latitude: 51.50135, Longitude: -0.14189, Uncertainty: 20}
	labCellX = lcsap.Estimate{Latitude: 51.45450, Longitude: -2.58790, Uncertainty: -1}
)

// gmlcStub is a GMLC on Diameter SLg.
type gmlcStub struct {
	id   *diameter.Identity
	mu   sync.Mutex
	conn *diameter.Conn
	lrr  chan *diameter.Message
}

func newGMLC(addr string, log *slog.Logger) (*gmlcStub, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	g := &gmlcStub{lrr: make(chan *diameter.Message, 8),
		id: &diameter.Identity{OriginHost: "gmlc.lab.hyperion", OriginRealm: "lab.hyperion", ProductName: "hyperion-sim-gmlc",
			VendorID: diameter.Vendor3GPP, Apps: []uint32{diameter.AppSLg}, HostIPs: []net.IP{ln.Addr().(*net.TCPAddr).IP}}}
	go diameter.ServeConns(context.Background(), ln, g.id, func(_ *diameter.Conn, req *diameter.Message) *diameter.Message {
		if req.App != diameter.AppSLg || req.Code != diameter.CmdLRR {
			return nil
		}
		g.lrr <- req
		return diameter.AnswerFor(g.id, req, diameter.AppSLg, diameter.Success, false)
	}, log, func(c *diameter.Conn) {
		g.mu.Lock()
		g.conn = c
		g.mu.Unlock()
	})
	return g, nil
}

func (g *gmlcStub) ready(d time.Duration) error {
	for deadline := time.Now().Add(d); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		g.mu.Lock()
		c := g.conn
		g.mu.Unlock()
		if c != nil && c.PeerHost != "" {
			return nil
		}
	}
	return errors.New("the MME did not connect to the GMLC stub")
}

func (g *gmlcStub) locate(imsi string, wait time.Duration) (*diameter.Message, error) {
	g.mu.Lock()
	c := g.conn
	g.mu.Unlock()
	if c == nil {
		return nil, errors.New("no SLg connection")
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return c.Request(ctx, diameter.ProvideLocationRequest(g.id, fmt.Sprintf("gmlc.lab.hyperion;%d", time.Now().UnixNano()),
		c.PeerHost, c.PeerRealm, imsi, 1, 30))
}

func (g *gmlcStub) awaitReport(d time.Duration) (*diameter.Message, error) {
	select {
	case m := <-g.lrr:
		return m, nil
	case <-time.After(d):
		return nil, errors.New("no Location-Report at the GMLC")
	}
}

// esmlcStub is an E-SMLC on SLs (LCS-AP over SCTP).
type esmlcStub struct {
	mu      sync.Mutex
	conn    *sctp.Conn
	reqs    chan *lcsap.PDU // Location-Requests
	cois    chan *lcsap.PDU // connection oriented information from the MME
	useLPPa atomic.Bool
	fail    atomic.Bool
}

func newESMLC(addr string, log *slog.Logger) (*esmlcStub, error) {
	host, ps, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, _ := strconv.Atoi(ps)
	ln, err := sctp.Listen([]net.IP{net.ParseIP(host)}, port, sctp.Config{OutStreams: 4, InStreams: 4})
	if err != nil {
		return nil, err
	}
	s := &esmlcStub{reqs: make(chan *lcsap.PDU, 8), cois: make(chan *lcsap.PDU, 8)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conn = c
			s.mu.Unlock()
			go s.read(c, log)
		}
	}()
	return s, nil
}

func (s *esmlcStub) read(c *sctp.Conn, log *slog.Logger) {
	buf := make([]byte, 65536)
	for {
		n, _, err := c.ReadMsg(buf)
		if err != nil {
			return
		}
		p, err := lcsap.Decode(append([]byte(nil), buf[:n]...))
		if err != nil {
			log.Warn("E-SMLC stub: undecodable LCS-AP", "err", err)
			continue
		}
		switch {
		case p.Code == lcsap.ProcLocationService && p.Type == lcsap.Initiating:
			s.reqs <- p
			go s.position(p)
		case p.Code == lcsap.ProcConnectionOrientedInfo:
			s.cois <- p
		}
	}
}

func (s *esmlcStub) send(p *lcsap.PDU) error {
	s.mu.Lock()
	c := s.conn
	s.mu.Unlock()
	if c == nil {
		return errors.New("no SLs association")
	}
	_, err := c.WriteMsg(p.Encode(), 1, lcsap.PPID)
	return err
}

func (s *esmlcStub) ready(d time.Duration) error {
	for deadline := time.Now().Add(d); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		s.mu.Lock()
		c := s.conn
		s.mu.Unlock()
		if c != nil {
			return nil
		}
	}
	return errors.New("the MME did not open SLs to the E-SMLC stub")
}

// position runs one positioning session: optionally an LPPa E-CID
// measurement through the MME and the serving eNodeB, then the answer.
func (s *esmlcStub) position(req *lcsap.PDU) {
	corr := req.Get(lcsap.IDCorrelationID)
	rsp := lcsap.New(lcsap.Successful, lcsap.ProcLocationService, lcsap.Reject).Add(lcsap.IDCorrelationID, lcsap.Reject, corr)
	if s.fail.Load() {
		s.send(lcsap.New(lcsap.Unsuccessful, lcsap.ProcLocationService, lcsap.Reject).Add(lcsap.IDCorrelationID, lcsap.Reject, corr).
			Add(lcsap.IDLCSCause, lcsap.Ignore, lcsap.EncLCSCauseUnspecified()))
		return
	}
	if s.useLPPa.Load() {
		s.send(lcsap.New(lcsap.Initiating, lcsap.ProcConnectionOrientedInfo, lcsap.Reject).
			Add(lcsap.IDCorrelationID, lcsap.Reject, corr).
			Add(lcsap.IDPayloadType, lcsap.Reject, lcsap.EncPayloadType(lcsap.PayloadLPPa)).
			Add(lcsap.IDAPDU, lcsap.Reject, lcsap.EncAPDU(lcsap.ECIDMeasurementInitiationRequest(11, 1))))
		select {
		case coi := <-s.cois:
			apdu, err := lcsap.DecAPDU(coi.Get(lcsap.IDAPDU))
			if err != nil {
				return
			}
			p, err := lcsap.DecodeLPPa(apdu)
			if err != nil || p.Type != lcsap.Successful {
				return
			}
			if _, ok := lcsap.ECIDServingCell(p); !ok {
				return
			}
		case <-time.After(5 * time.Second):
			return
		}
	}
	s.send(rsp.Add(lcsap.IDLocationEstimate, lcsap.Reject, lcsap.EncGeographicalArea(smlcFix)).
		Add(lcsap.IDAccuracyFulfillment, lcsap.Reject, lcsap.EncAccuracyFulfillment(true)))
}

// answerLPPa plays the eNodeB side of an E-CID measurement.
func (u *ueSim) answerLPPa() error {
	p, err := u.expect(isMsg(s1ap.ProcDownlinkUEAssociatedLPPa, s1ap.Initiating), "DownlinkUEAssociatedLPPaTransport")
	if err != nil {
		return err
	}
	req, err := lcsap.DecodeLPPa(p.LPPaPDU())
	if err != nil || req.Code != lcsap.LPPaProcECIDInitiation {
		return fmt.Errorf("LPPa request: %v", err)
	}
	rsp := lcsap.ECIDMeasurementInitiationResponse(req.TransactionID, 1, 2, u.enb.ecgi, u.enb.tai.TAC)
	return u.enb.send(s1ap.UplinkUEAssociatedLPPaTransport(u.mmeID, u.enbID, 0, rsp), 1)
}

func checkPLA(a *diameter.Message, want lcsap.Estimate) error {
	if code, exp := answerCode(a); code != diameter.Success || exp {
		return fmt.Errorf("PLA result %d (experimental %v)", code, exp)
	}
	le := a.Find(diameter.AVPLocationEstimate, diameter.Vendor3GPP)
	if le == nil {
		return errors.New("PLA without Location-Estimate")
	}
	got, ok := lcsap.ParseGAD(le.Data)
	if !ok || math.Abs(got.Latitude-want.Latitude) > 1e-3 || math.Abs(got.Longitude-want.Longitude) > 1e-3 {
		return fmt.Errorf("location %+v, want %+v", got, want)
	}
	if a.Find(diameter.AVPECGI, diameter.Vendor3GPP) == nil {
		return errors.New("PLA without ECGI")
	}
	return nil
}

// runLCS exercises location services against the GMLC and E-SMLC stubs.
func runLCS(s *stepper, enb *enbSim, prefix string, gmlc *gmlcStub, smlc *esmlcStub) {
	if !s.step("LCS: GMLC (SLg) and E-SMLC (SLs, LCS-AP over SCTP) connected", func() error {
		if err := gmlc.ready(15 * time.Second); err != nil {
			return err
		}
		return smlc.ready(15 * time.Second)
	}) {
		return
	}
	u := newUE(imsiN(prefix, 95), key(testK), key(testOPc))
	if !s.step("LCS: attach a UE to locate", func() error { return u.attach(enb, "internet") }) {
		return
	}
	s.step("LCS: PLR -> E-SMLC -> LPPa E-CID via the eNodeB -> PLA with the estimate", func() error {
		smlc.useLPPa.Store(true)
		defer smlc.useLPPa.Store(false)
		type res struct {
			a   *diameter.Message
			err error
		}
		ans := make(chan res, 1)
		go func() { a, err := gmlc.locate(u.imsi, 10*time.Second); ans <- res{a, err} }()
		if err := u.answerLPPa(); err != nil {
			return err
		}
		r := <-ans
		if r.err != nil {
			return r.err
		}
		return checkPLA(r.a, smlcFix)
	})
	s.step("LCS: E-SMLC positioning fails -> PLA from the configured cell location", func() error {
		smlc.fail.Store(true)
		defer smlc.fail.Store(false)
		a, err := gmlc.locate(u.imsi, 10*time.Second)
		if err != nil {
			return err
		}
		return checkPLA(a, labCellX)
	})
	s.step("LCS: PLR for an idle UE -> paging -> SERVICE REQUEST -> located", func() error {
		if err := u.release(); err != nil {
			return err
		}
		type res struct {
			a   *diameter.Message
			err error
		}
		ans := make(chan res, 1)
		go func() { a, err := gmlc.locate(u.imsi, 15*time.Second); ans <- res{a, err} }()
		e, err := u.awaitPaging()
		if err != nil {
			return err
		}
		if err := u.serviceRequest(e); err != nil {
			return err
		}
		r := <-ans
		if r.err != nil {
			return r.err
		}
		return checkPLA(r.a, smlcFix)
	})
	s.step("LCS: PLR for an unknown subscriber -> user unknown", func() error {
		a, err := gmlc.locate(imsiN(prefix, 398), 5*time.Second)
		if err != nil {
			return err
		}
		if code, exp := answerCode(a); code != diameter.ErrorUserUnknown || !exp {
			return fmt.Errorf("PLA result %d", code)
		}
		return nil
	})
	s.step("LCS: detach", func() error { return u.detach() })
	eu := newUE(imsiN(prefix, 96), key(testK), key(testOPc))
	eu.emergency = true
	s.step("LCS: emergency attach -> Location-Report (emergency call origination)", func() error {
		if err := eu.attach(enb, ""); err != nil {
			return err
		}
		r, err := gmlc.awaitReport(3 * time.Second)
		if err != nil {
			return err
		}
		if ev := r.Find(diameter.AVPLocationEvent, diameter.Vendor3GPP); ev == nil || ev.Uint32() != diameter.EventEmergencyOrigination {
			return errors.New("LRR is not an emergency call origination")
		}
		if r.Find(diameter.AVPLocationEstimate, diameter.Vendor3GPP) == nil || r.Find(diameter.AVPECGI, diameter.Vendor3GPP) == nil {
			return errors.New("LRR without location estimate or ECGI")
		}
		return nil
	})
	s.step("LCS: emergency detach -> Location-Report (emergency call release)", func() error {
		if err := eu.detach(); err != nil {
			return err
		}
		r, err := gmlc.awaitReport(3 * time.Second)
		if err != nil {
			return err
		}
		if ev := r.Find(diameter.AVPLocationEvent, diameter.Vendor3GPP); ev == nil || ev.Uint32() != diameter.EventEmergencyRelease {
			return errors.New("LRR is not an emergency call release")
		}
		return nil
	})
}
