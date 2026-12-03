package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"

	"lodestarnetworks.co.uk/mme/internal/gtpu"
	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/nas"
)

// sgwStub is a minimal SGW-C/PGW-C for exercising the MME's S11 interface.
type sgwStub struct {
	conn   *gtpv2.Conn
	ip     net.IP
	log    *slog.Logger
	mu     sync.Mutex
	byTEID map[uint32]*sgwSession
	byIMSI map[string]*sgwSession
	cp     map[uint32]*sgwBearer // S11-U TEIDs
	gtpu   *gtpu.Conn
	teid   atomic.Uint32
	nextIP atomic.Uint32
	stats  struct {
		csr, mbr, dsr, rab, cbr, ubr, dbr, mmeChanges, dsrLocal, cidft, didft, cnr, nrBytes, cpUL atomic.Uint64
		suspend, resume                                                                           atomic.Uint64
	}
}

type sgwBearer struct {
	ebi     uint8
	sgwTEID uint32
	enbTEID uint32
	enbIP   net.IP
	qci     uint8
	mmeS11U *gtpv2.FTEID // control plane CIoT downlink endpoint at the MME
}

type sgwSession struct {
	imsi    string
	mmeTEID uint32
	mmeAddr *net.UDPAddr
	sgwTEID uint32
	bearers map[uint8]*sgwBearer
	pdns    map[uint8]string // default EBI -> APN
}

func newSGW(addr string, log *slog.Logger) (*sgwStub, error) {
	s := &sgwStub{log: log, byTEID: map[uint32]*sgwSession{}, byIMSI: map[string]*sgwSession{}, cp: map[uint32]*sgwBearer{}}
	s.teid.Store(0x1000)
	s.nextIP.Store(2)
	c, err := gtpv2.Listen(addr, 1, s.handle, log)
	if err != nil {
		return nil, err
	}
	s.conn = c
	s.ip = c.LocalAddr().IP
	u, err := gtpu.Listen(net.JoinHostPort(s.ip.String(), "2152"), s.s11u, log)
	if err != nil {
		return nil, err
	}
	s.gtpu = u
	return s, nil
}

func (s *sgwStub) serve(ctx context.Context) {
	go s.gtpu.Serve(ctx)
	s.conn.Serve(ctx)
}

// s11u answers control plane CIoT uplink data with an echo downlink, as
// an application server would.
func (s *sgwStub) s11u(teid uint32, payload []byte, _ *net.UDPAddr) {
	s.mu.Lock()
	b := s.cp[teid]
	s.mu.Unlock()
	if b == nil || b.mmeS11U == nil {
		return
	}
	s.stats.cpUL.Add(1)
	src, dst, sport, dport, data, ok := udpPayload(payload)
	if !ok {
		return
	}
	s.gtpu.Send(&net.UDPAddr{IP: b.mmeS11U.IP(), Port: 2152}, b.mmeS11U.TEID,
		udpPacket(dst, src, dport, sport, append([]byte("echo:"), data...)))
}

func (s *sgwStub) session(imsi string) *sgwSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byIMSI[imsi]
}

func (s *sgwStub) handle(peer *net.UDPAddr, req *gtpv2.Message) *gtpv2.Message {
	switch req.Type {
	case gtpv2.CreateSessionRequest:
		return s.csr(peer, req)
	case gtpv2.ModifyBearerRequest:
		return s.mbr(req)
	case gtpv2.SuspendNotification, gtpv2.ResumeNotification:
		rt := gtpv2.SuspendAcknowledge
		if req.Type == gtpv2.ResumeNotification {
			rt = gtpv2.ResumeAcknowledge
			s.stats.resume.Add(1)
		} else {
			s.stats.suspend.Add(1)
		}
		s.mu.Lock()
		x := s.byTEID[req.TEID]
		s.mu.Unlock()
		if x == nil {
			return gtpv2.New(rt, 0, true, gtpv2.Cause(gtpv2.CauseContextNotFound))
		}
		return gtpv2.New(rt, x.mmeTEID, true, gtpv2.Cause(gtpv2.CauseAccepted))
	case gtpv2.DeleteSessionRequest:
		return s.dsr(req)
	case gtpv2.ReleaseAccessBearersRequest:
		s.stats.rab.Add(1)
		s.mu.Lock()
		if x := s.byTEID[req.TEID]; x != nil {
			for _, b := range x.bearers {
				b.enbTEID = 0
			}
			s.mu.Unlock()
			return gtpv2.New(gtpv2.ReleaseAccessBearersResponse, x.mmeTEID, true, gtpv2.Cause(gtpv2.CauseAccepted))
		}
		s.mu.Unlock()
		return gtpv2.New(gtpv2.ReleaseAccessBearersResponse, 0, true, gtpv2.Cause(gtpv2.CauseContextNotFound))
	case gtpv2.DDNFailureIndication:
		s.log.Info("sgw: DDN failure indication received")
	case gtpv2.CreateIndirectFwdTunnelRequest:
		s.stats.cidft.Add(1)
		s.mu.Lock()
		sess := s.byTEID[req.TEID]
		s.mu.Unlock()
		if sess == nil {
			return gtpv2.New(gtpv2.CreateIndirectFwdTunnelResponse, 0, true, gtpv2.Cause(gtpv2.CauseContextNotFound))
		}
		rsp := gtpv2.New(gtpv2.CreateIndirectFwdTunnelResponse, sess.mmeTEID, true, gtpv2.Cause(gtpv2.CauseAccepted))
		for _, bc := range req.FindAll(gtpv2.IEBearerContext, 0) {
			ebi := gtpv2.FindIE(bc.Children(), gtpv2.IEEBI, 0).U8()
			rsp.Add(gtpv2.Grouped(gtpv2.IEBearerContext, 0, gtpv2.EBI(0, ebi), gtpv2.Cause(gtpv2.CauseAccepted),
				gtpv2.FTEID{Interface: gtpv2.IfSGWDLForwarding, TEID: s.teid.Add(1), IPv4: s.ip}.IE(0)))
		}
		return rsp
	case gtpv2.ChangeNotificationRequest:
		s.stats.cnr.Add(1)
		for _, ie := range req.FindAll(gtpv2.IESecRATUsage, 0) {
			if len(ie.Data) >= 27 {
				s.stats.nrBytes.Add(binary.BigEndian.Uint64(ie.Data[11:]) + binary.BigEndian.Uint64(ie.Data[19:]))
			}
		}
		s.mu.Lock()
		sess := s.byTEID[req.TEID]
		s.mu.Unlock()
		if sess == nil {
			return gtpv2.New(gtpv2.ChangeNotificationResponse, 0, true, gtpv2.Cause(gtpv2.CauseContextNotFound))
		}
		return gtpv2.New(gtpv2.ChangeNotificationResponse, sess.mmeTEID, true, req.Find(gtpv2.IEIMSI, 0), gtpv2.Cause(gtpv2.CauseAccepted))
	case gtpv2.DeleteIndirectFwdTunnelRequest:
		s.stats.didft.Add(1)
		return gtpv2.New(gtpv2.DeleteIndirectFwdTunnelResponse, 0, true, gtpv2.Cause(gtpv2.CauseAccepted))
	}
	return nil
}

func (s *sgwStub) csr(peer *net.UDPAddr, req *gtpv2.Message) *gtpv2.Message {
	s.stats.csr.Add(1)
	imsiIE := req.Find(gtpv2.IEIMSI, 0)
	mmeF, err := gtpv2.ParseFTEID(req.Find(gtpv2.IEFTEID, 0))
	bc := req.Find(gtpv2.IEBearerContext, 0).Children()
	ebiIE := gtpv2.FindIE(bc, gtpv2.IEEBI, 0)
	if imsiIE == nil || err != nil || ebiIE == nil {
		return gtpv2.New(gtpv2.CreateSessionResponse, 0, true, gtpv2.Cause(gtpv2.CauseMandatoryIEMissing))
	}
	imsi := decodeTBCD(imsiIE.Data)
	ebi := ebiIE.U8()
	apn := gtpv2.DecodeAPN(req.Find(gtpv2.IEAPN, 0).DataOrNil())
	qos, _ := gtpv2.ParseBearerQoS(gtpv2.FindIE(bc, gtpv2.IEBearerQoS, 0))
	s.mu.Lock()
	sess := s.byTEID[req.TEID]
	if sess == nil {
		sess = &sgwSession{imsi: imsi, sgwTEID: s.teid.Add(1), bearers: map[uint8]*sgwBearer{}, pdns: map[uint8]string{}}
		s.byTEID[sess.sgwTEID] = sess
		s.byIMSI[imsi] = sess
	}
	sess.mmeTEID, sess.mmeAddr = mmeF.TEID, &net.UDPAddr{IP: mmeF.IP(), Port: 2123}
	b := &sgwBearer{ebi: ebi, sgwTEID: s.teid.Add(1), qci: qos.QCI}
	if f, err := gtpv2.ParseFTEID(gtpv2.FindIE(bc, gtpv2.IEFTEID, 7)); err == nil {
		// Control plane CIoT: user data flows over S11-U with the MME.
		b.mmeS11U = &f
		s.cp[b.sgwTEID] = b
	}
	sess.bearers[ebi] = b
	sess.pdns[ebi] = apn
	n := s.nextIP.Add(1)
	s.mu.Unlock()
	ip := net.IPv4(10, 45, byte(n>>8), byte(n))
	pco := &nas.PCO{}
	pco.Add(nas.PCODNSv4, []byte{10, 45, 0, 1})
	ambr := req.Find(gtpv2.IEAMBR, 0)
	if ambr == nil {
		ambr = gtpv2.AMBR(50000, 100000)
	}
	bcIEs := []*gtpv2.IE{gtpv2.EBI(0, ebi), gtpv2.Cause(gtpv2.CauseAccepted),
		gtpv2.FTEID{Interface: gtpv2.IfS1USGW, TEID: b.sgwTEID, IPv4: s.ip}.IE(0),
		gtpv2.FTEID{Interface: gtpv2.IfS5S8PGWU, TEID: b.sgwTEID + 0x100000, IPv4: s.ip}.IE(2),
		qos.IE(), gtpv2.Raw(gtpv2.IEChargingID, 0, []byte{0, 0, 0, ebi})}
	if b.mmeS11U != nil {
		bcIEs = append(bcIEs, gtpv2.FTEID{Interface: 39, TEID: b.sgwTEID, IPv4: s.ip}.IE(6))
	}
	return gtpv2.New(gtpv2.CreateSessionResponse, sess.mmeTEID, true,
		gtpv2.Cause(gtpv2.CauseAccepted),
		gtpv2.FTEID{Interface: gtpv2.IfS11SGW, TEID: sess.sgwTEID, IPv4: s.ip}.IE(0),
		gtpv2.FTEID{Interface: gtpv2.IfS5S8PGWC, TEID: 0x9000 + uint32(ebi), IPv4: s.ip}.IE(1),
		gtpv2.PAA{Type: gtpv2.PDNIPv4, IPv4: ip}.IE(), gtpv2.U8IE(gtpv2.IEAPNRestriction, 0, 0), ambr,
		gtpv2.Raw(gtpv2.IEPCO, 0, pco.Encode()),
		gtpv2.Grouped(gtpv2.IEBearerContext, 0, bcIEs...),
		gtpv2.Recovery(1))
}

func (s *sgwStub) mbr(req *gtpv2.Message) *gtpv2.Message {
	s.stats.mbr.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.byTEID[req.TEID]
	if sess == nil {
		return gtpv2.New(gtpv2.ModifyBearerResponse, 0, true, gtpv2.Cause(gtpv2.CauseContextNotFound))
	}
	if f, err := gtpv2.ParseFTEID(req.Find(gtpv2.IEFTEID, 0)); err == nil {
		// MME change (TAU or handover to another pool member).
		sess.mmeTEID, sess.mmeAddr = f.TEID, &net.UDPAddr{IP: f.IP(), Port: 2123}
		s.stats.mmeChanges.Add(1)
	}
	rsp := gtpv2.New(gtpv2.ModifyBearerResponse, sess.mmeTEID, true, gtpv2.Cause(gtpv2.CauseAccepted))
	for _, bc := range gtpv2.FindAllIE(req.IEs, gtpv2.IEBearerContext, 0) {
		ch := bc.Children()
		ebi := gtpv2.FindIE(ch, gtpv2.IEEBI, 0).U8()
		f, err := gtpv2.ParseFTEID(gtpv2.FindIE(ch, gtpv2.IEFTEID, 0))
		b := sess.bearers[ebi]
		if b == nil {
			rsp.Add(gtpv2.Grouped(gtpv2.IEBearerContext, 0, gtpv2.EBI(0, ebi), gtpv2.Cause(gtpv2.CauseContextNotFound)))
			continue
		}
		if err != nil {
			rsp.Add(gtpv2.Grouped(gtpv2.IEBearerContext, 0, gtpv2.EBI(0, ebi), gtpv2.Cause(gtpv2.CauseAccepted)))
			continue
		}
		b.enbTEID, b.enbIP = f.TEID, f.IPv4
		rsp.Add(gtpv2.Grouped(gtpv2.IEBearerContext, 0, gtpv2.EBI(0, ebi), gtpv2.Cause(gtpv2.CauseAccepted),
			gtpv2.FTEID{Interface: gtpv2.IfS1USGW, TEID: b.sgwTEID, IPv4: s.ip}.IE(0)))
	}
	return rsp
}

func (s *sgwStub) dsr(req *gtpv2.Message) *gtpv2.Message {
	s.stats.dsr.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.byTEID[req.TEID]
	if sess == nil {
		return gtpv2.New(gtpv2.DeleteSessionResponse, 0, true, gtpv2.Cause(gtpv2.CauseContextNotFound))
	}
	lbi := req.Find(gtpv2.IEEBI, 0).U8()
	if ind := req.Find(gtpv2.IEIndication, 0); ind == nil || len(ind.Data) == 0 || ind.Data[0]&gtpv2.IndOI == 0 {
		s.stats.dsrLocal.Add(1) // SGW-only release (SGW change / move to 5GS)
	}
	delete(sess.pdns, lbi)
	delete(sess.bearers, lbi)
	if len(sess.pdns) == 0 {
		delete(s.byTEID, sess.sgwTEID)
		if s.byIMSI[sess.imsi] == sess {
			delete(s.byIMSI, sess.imsi)
		}
	}
	return gtpv2.New(gtpv2.DeleteSessionResponse, sess.mmeTEID, true, gtpv2.Cause(gtpv2.CauseAccepted))
}

// downlinkData sends a DOWNLINK DATA NOTIFICATION for the UE.
func (s *sgwStub) downlinkData(ctx context.Context, imsi string) error {
	sess := s.session(imsi)
	if sess == nil {
		return fmt.Errorf("no SGW session for %s", imsi)
	}
	var ebi uint8
	for e := range sess.pdns {
		ebi = e
		break
	}
	rsp, err := s.conn.Request(ctx, sess.mmeAddr, gtpv2.New(gtpv2.DownlinkDataNotification, sess.mmeTEID, true,
		gtpv2.EBI(0, ebi), gtpv2.Raw(gtpv2.IEARP, 0, []byte{0x24})))
	if err != nil {
		return err
	}
	if c := rsp.Find(gtpv2.IECause, 0).U8(); c != gtpv2.CauseAccepted {
		return fmt.Errorf("DDN ack cause %d", c)
	}
	return nil
}

// createBearer asks the MME for a dedicated VoLTE-like bearer (QCI 1, GBR).
func (s *sgwStub) createBearer(ctx context.Context, imsi string, lbi uint8) (uint8, *gtpv2.Message, error) {
	sess := s.session(imsi)
	if sess == nil {
		return 0, nil, fmt.Errorf("no SGW session for %s", imsi)
	}
	teid := s.teid.Add(1)
	// TFT: create new TFT, 1 packet filter, bidirectional, single remote port 5004.
	tft := []byte{0x21, 0x31, 0x00, 0x03, 0x50, 0x13, 0x8c}
	q := gtpv2.BearerQoS{QCI: 1, PL: 2, PCI: false, PVI: true, MBRUL: 128, MBRDL: 128, GBRUL: 64, GBRDL: 64}
	req := gtpv2.New(gtpv2.CreateBearerRequest, sess.mmeTEID, true, gtpv2.EBI(0, lbi),
		gtpv2.Grouped(gtpv2.IEBearerContext, 0, gtpv2.EBI(0, 0), gtpv2.Raw(gtpv2.IEBearerTFT, 0, tft),
			gtpv2.FTEID{Interface: gtpv2.IfS1USGW, TEID: teid, IPv4: s.ip}.IE(0),
			gtpv2.FTEID{Interface: gtpv2.IfS5S8PGWU, TEID: teid + 0x100000, IPv4: s.ip}.IE(1),
			q.IE(), gtpv2.Raw(gtpv2.IEChargingID, 0, []byte{0, 0, 1, 0})))
	s.stats.cbr.Add(1)
	rsp, err := s.conn.Request(ctx, sess.mmeAddr, req)
	if err != nil {
		return 0, nil, err
	}
	c := rsp.Find(gtpv2.IECause, 0).U8()
	if !gtpv2.Accepted(c) {
		return 0, rsp, fmt.Errorf("create bearer response cause %d", c)
	}
	bc := rsp.Find(gtpv2.IEBearerContext, 0).Children()
	ebi := gtpv2.FindIE(bc, gtpv2.IEEBI, 0).U8()
	enbF, err := gtpv2.ParseFTEID(gtpv2.FindIE(bc, gtpv2.IEFTEID, 0))
	if err != nil {
		return 0, rsp, fmt.Errorf("create bearer response without eNB F-TEID")
	}
	s.mu.Lock()
	sess.bearers[ebi] = &sgwBearer{ebi: ebi, sgwTEID: teid, enbTEID: enbF.TEID, enbIP: enbF.IPv4, qci: 1}
	s.mu.Unlock()
	return ebi, rsp, nil
}

// deleteBearer asks the MME to remove a dedicated bearer.
func (s *sgwStub) deleteBearer(ctx context.Context, imsi string, ebi uint8) error {
	sess := s.session(imsi)
	if sess == nil {
		return fmt.Errorf("no SGW session for %s", imsi)
	}
	s.stats.dbr.Add(1)
	rsp, err := s.conn.Request(ctx, sess.mmeAddr, gtpv2.New(gtpv2.DeleteBearerRequest, sess.mmeTEID, true, gtpv2.EBI(1, ebi)))
	if err != nil {
		return err
	}
	if c := rsp.Find(gtpv2.IECause, 0).U8(); !gtpv2.Accepted(c) {
		return fmt.Errorf("delete bearer response cause %d", c)
	}
	s.mu.Lock()
	delete(sess.bearers, ebi)
	s.mu.Unlock()
	return nil
}

func decodeTBCD(b []byte) string {
	out := make([]byte, 0, 2*len(b))
	for _, x := range b {
		for _, n := range []byte{x & 0xf, x >> 4} {
			if n == 0xf {
				return string(out)
			}
			out = append(out, '0'+n)
		}
	}
	return string(out)
}
