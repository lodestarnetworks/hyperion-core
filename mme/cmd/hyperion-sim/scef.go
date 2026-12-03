package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/nas"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
	"lodestarnetworks.co.uk/mme/internal/sec"
)

// scefStub is a Service Capability Exposure Function on Diameter T6a.
type scefStub struct {
	id   *diameter.Identity
	mu   sync.Mutex
	conn *diameter.Conn
	reqs chan *diameter.Message // CMR and ODR received
}

func newSCEF(addr string, log *slog.Logger) (*scefStub, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &scefStub{reqs: make(chan *diameter.Message, 16),
		id: &diameter.Identity{OriginHost: "scef.lab.hyperion", OriginRealm: "lab.hyperion", ProductName: "hyperion-sim-scef",
			VendorID: diameter.Vendor3GPP, Apps: []uint32{diameter.AppT6a}, HostIPs: []net.IP{ln.Addr().(*net.TCPAddr).IP}}}
	go diameter.ServeConns(context.Background(), ln, s.id, func(_ *diameter.Conn, req *diameter.Message) *diameter.Message {
		if req.App != diameter.AppT6a || (req.Code != diameter.CmdCMR && req.Code != diameter.CmdODR) {
			return nil
		}
		s.reqs <- req
		return diameter.AnswerFor(s.id, req, diameter.AppT6a, diameter.Success, false)
	}, log, func(c *diameter.Conn) {
		s.mu.Lock()
		s.conn = c
		s.mu.Unlock()
	})
	return s, nil
}

func (s *scefStub) ready(d time.Duration) error {
	for deadline := time.Now().Add(d); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		s.mu.Lock()
		c := s.conn
		s.mu.Unlock()
		if c != nil && c.PeerHost != "" {
			return nil
		}
	}
	return errors.New("the MME did not connect to the SCEF stub")
}

func (s *scefStub) await(cmd uint32, d time.Duration) (*diameter.Message, error) {
	deadline := time.After(d)
	for {
		select {
		case m := <-s.reqs:
			if m.Code == cmd {
				return m, nil
			}
		case <-deadline:
			return nil, fmt.Errorf("no %s at the SCEF", diameter.CommandName(cmd, true))
		}
	}
}

func (s *scefStub) mtData(imsi string, ebi uint8, data []byte, wait time.Duration) (*diameter.Message, error) {
	s.mu.Lock()
	c := s.conn
	s.mu.Unlock()
	if c == nil {
		return nil, errors.New("no T6a connection")
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return c.Request(ctx, diameter.MTDataRequest(s.id, fmt.Sprintf("scef.lab.hyperion;%d", time.Now().UnixNano()),
		c.PeerHost, c.PeerRealm, imsi, ebi, data))
}

// cpWake answers paging with a CONTROL PLANE SERVICE REQUEST without data.
func (u *ueSim) cpWake(e *enbSim) error {
	u.connect(e)
	req := nas.NewEMM(nas.CPServiceRequest).SetU8(nas.FCPServiceType, 1).SetU8(nas.FNASKSI, u.sec.KSI)
	pdu, err := u.sec.Seal(req.MustEncode(false), nas.SHTIntegrity, sec.Uplink)
	if err != nil {
		return err
	}
	st := &s1ap.STMSI{MMEC: u.guti.MMEC, MTMSI: u.guti.MTMSI}
	if err := e.send(s1ap.InitialUEMessage(u.enbID, pdu, e.tai, e.ecgi, s1ap.RRCMTAccess, st, nil), 1); err != nil {
		return err
	}
	_, err = u.expectNAS(nas.ServiceAccept)
	return err
}

func (u *ueSim) expectNIDD(want []byte) error {
	dl, err := u.expectNAS(nas.ESMDataTransport)
	if err != nil {
		return err
	}
	if got := dl.Get(nas.FUserData); !bytes.Equal(got, want) {
		return fmt.Errorf("downlink non-IP data %q, want %q", got, want)
	}
	return nil
}

// runT6a exercises non-IP data delivery through the SCEF stub.
func runT6a(s *stepper, enb *enbSim, prefix string, scef *scefStub) {
	u := newUE(imsiN(prefix, 90), key(testK), key(testOPc))
	u.netCap, u.ciot = ueNetCapCIoT, ciotOpts{cp: true, nonIP: true}
	if !s.step("T6a: SCEF connected (CER/CEA advertising T6a)", func() error { return scef.ready(15 * time.Second) }) {
		return
	}
	if !s.step("T6a: CIoT attach with a non-IP PDN -> Connection-Management (establish)", func() error {
		if err := u.attach(enb, ""); err != nil {
			return err
		}
		cmr, err := scef.await(diameter.CmdCMR, 2*time.Second)
		if err != nil {
			return err
		}
		if a := cmr.Find(diameter.AVPConnectionAction, diameter.Vendor3GPP); a == nil || a.Uint32() != diameter.ConnectionEstablishment {
			return errors.New("CMR without connection establishment")
		}
		if apn := cmr.Find(diameter.AVPServiceSelection, 0).String(); apn != "nidd" {
			return fmt.Errorf("CMR for APN %q", apn)
		}
		return nil
	}) {
		return
	}
	s.step("T6a: uplink non-IP data in NAS -> MO-Data at the SCEF", func() error {
		payload := []byte("meter=42.7;battery=91")
		if err := u.sendUL(nas.NewESM(nas.ESMDataTransport, u.pdnEBI, 0).Set(nas.FUserData, payload), nas.SHTIntegrityCiphered); err != nil {
			return err
		}
		odr, err := scef.await(diameter.CmdODR, 2*time.Second)
		if err != nil {
			return err
		}
		if !bytes.Equal(odr.Find(diameter.AVPNonIPData, diameter.Vendor3GPP).Data, payload) {
			return errors.New("ODR does not carry the uplink data")
		}
		return nil
	})
	s.step("T6a: MT-Data to a connected UE -> ESM DATA TRANSPORT", func() error {
		data := []byte("set-interval=600")
		done := make(chan error, 1)
		go func() { done <- u.expectNIDD(data) }()
		a, err := scef.mtData(u.imsi, u.pdnEBI, data, 5*time.Second)
		if err != nil {
			return err
		}
		if code, exp := answerCode(a); code != diameter.Success || exp {
			return fmt.Errorf("TDA result %d", code)
		}
		return <-done
	})
	s.step("T6a: MT-Data to an idle UE -> paging -> control plane service request", func() error {
		if err := u.release(); err != nil {
			return err
		}
		data := []byte("reboot")
		type res struct {
			a   *diameter.Message
			err error
		}
		ans := make(chan res, 1)
		go func() { a, err := scef.mtData(u.imsi, u.pdnEBI, data, 15*time.Second); ans <- res{a, err} }()
		e, err := u.awaitPaging()
		if err != nil {
			return err
		}
		if err := u.cpWake(e); err != nil {
			return err
		}
		if err := u.expectNIDD(data); err != nil {
			return err
		}
		r := <-ans
		if r.err != nil {
			return r.err
		}
		if code, exp := answerCode(r.a); code != diameter.Success || exp {
			return fmt.Errorf("TDA result %d", code)
		}
		return nil
	})
	s.step("T6a: detach -> Connection-Management (release)", func() error {
		if err := u.detach(); err != nil {
			return err
		}
		cmr, err := scef.await(diameter.CmdCMR, 2*time.Second)
		if err != nil {
			return err
		}
		if a := cmr.Find(diameter.AVPConnectionAction, diameter.Vendor3GPP); a == nil || a.Uint32() != diameter.ConnectionRelease {
			return errors.New("CMR without connection release")
		}
		return nil
	})
}
