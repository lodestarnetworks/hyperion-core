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
	"lodestarnetworks.co.uk/mme/internal/sms"
)

// smscStub is an SMS centre on Diameter SGd: it accepts the MME's
// connection, answers MO-Forward-Short-Message and sends
// MT-Forward-Short-Message requests over the same connection.
type smscStub struct {
	id   *diameter.Identity
	mu   sync.Mutex
	conn *diameter.Conn
	mo   chan *diameter.Message
	fail uint32 // experimental result for the next OFR (0: success)
}

// Lab service centre address and TPDUs (TS 23.040 9.2.2).
var (
	labSC = "447700900000"
	// SMS-SUBMIT to +447700900123, 7-bit "Hi".
	labSubmit = []byte{0x01, 0x07, 0x0c, 0x91, 0x44, 0x77, 0x00, 0x09, 0x10, 0x32, 0x00, 0x00, 0x02, 0xc8, 0x34}
	// SMS-DELIVER from +447700900999, 7-bit "Hi".
	labDeliver = []byte{0x04, 0x0c, 0x91, 0x44, 0x77, 0x00, 0x09, 0x99, 0x99, 0x00, 0x00,
		0x62, 0x21, 0x20, 0x01, 0x03, 0x00, 0x00, 0x02, 0xc8, 0x34}
	// SMS-SUBMIT-REPORT (RP-ACK user data) and SMS-DELIVER-REPORT (RP-ERROR user data).
	labSubmitReport  = []byte{0x01, 0x00, 0x62, 0x21, 0x20, 0x01, 0x03, 0x00, 0x00}
	labDeliverReport = []byte{0x00, 0xd3, 0x00} // TP-FCS memory capacity exceeded
)

func newSMSC(addr string, log *slog.Logger) (*smscStub, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &smscStub{mo: make(chan *diameter.Message, 8),
		id: &diameter.Identity{OriginHost: "smsc.lab.hyperion", OriginRealm: "lab.hyperion", ProductName: "hyperion-sim-smsc",
			VendorID: diameter.Vendor3GPP, Apps: []uint32{diameter.AppSGd}, HostIPs: []net.IP{ln.Addr().(*net.TCPAddr).IP}}}
	go diameter.ServeConns(context.Background(), ln, s.id, s.handle, log, func(c *diameter.Conn) {
		s.mu.Lock()
		s.conn = c
		s.mu.Unlock()
	})
	return s, nil
}

func (s *smscStub) handle(_ *diameter.Conn, req *diameter.Message) *diameter.Message {
	if req.App != diameter.AppSGd || req.Code != diameter.CmdOFR {
		return nil
	}
	s.mo <- req
	s.mu.Lock()
	fail := s.fail
	s.fail = 0
	s.mu.Unlock()
	if fail != 0 {
		a := diameter.AnswerFor(s.id, req, diameter.AppSGd, fail, true)
		return a.Add(diameter.Group(diameter.AVPSMDeliveryFailureCause, diameter.Vendor3GPP,
			diameter.U32(diameter.AVPSMEnumeratedDeliveryFailureCause, diameter.Vendor3GPP, diameter.SMFailUnknownServiceCentre)))
	}
	a := diameter.AnswerFor(s.id, req, diameter.AppSGd, diameter.Success, false)
	return a.Add(diameter.Octets(diameter.AVPSMRPUI, diameter.Vendor3GPP, labSubmitReport))
}

func (s *smscStub) ready(d time.Duration) error {
	for deadline := time.Now().Add(d); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		s.mu.Lock()
		c := s.conn
		s.mu.Unlock()
		if c != nil && c.PeerHost != "" {
			return nil
		}
	}
	return errors.New("the MME did not connect to the SMS centre stub")
}

// sendMT sends an MT-Forward-Short-Message and returns the answer.
func (s *smscStub) sendMT(imsi string, wait time.Duration) (*diameter.Message, error) {
	s.mu.Lock()
	c := s.conn
	s.mu.Unlock()
	if c == nil {
		return nil, errors.New("no SGd connection")
	}
	req := diameter.MTForwardRequest(s.id, fmt.Sprintf("smsc.lab.hyperion;%d", time.Now().UnixNano()), c.PeerHost, c.PeerRealm,
		imsi, ident2TBCD(labSC), labDeliver, false)
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return c.Request(ctx, req)
}

func ident2TBCD(d string) []byte { return sms.SCAddress(sms.Address(d)) }

// awaitMO waits for an OFR from the MME.
func (s *smscStub) awaitMO(d time.Duration) (*diameter.Message, error) {
	select {
	case m := <-s.mo:
		return m, nil
	case <-time.After(d):
		return nil, errors.New("no MO-Forward-Short-Message at the SMS centre")
	}
}

// answerCode returns the Result-Code or Experimental-Result-Code of an answer.
func answerCode(a *diameter.Message) (uint32, bool) {
	if rc := a.Find(diameter.AVPResultCode, 0); rc != nil {
		return rc.Uint32(), false
	}
	if er := a.Find(diameter.AVPExperimentalResult, 0); er != nil {
		return diameter.Find(er.Children(), diameter.AVPExperimentalResultCode, 0).Uint32(), true
	}
	return 0, false
}

// ---- UE side of SMS in MME ----

// expectCP waits for a DOWNLINK NAS TRANSPORT and decodes its CP message.
func (u *ueSim) expectCP() (*sms.CP, error) {
	dl, err := u.expectNAS(nas.DLNASTransport)
	if err != nil {
		return nil, err
	}
	return sms.ParseCP(dl.Get(nas.FNASContainer))
}

func (u *ueSim) sendCP(c *sms.CP) error {
	return u.sendUL(nas.NewEMM(nas.ULNASTransport).Set(nas.FNASContainer, c.Marshal()), nas.SHTIntegrityCiphered)
}

// moSMS submits a short message and returns the network's RP answer.
func (u *ueSim) moSMS(ti, mr uint8, rpdu []byte) (*sms.RP, error) {
	if err := u.sendCP(&sms.CP{TI: ti, Type: sms.CPData, RPDU: rpdu}); err != nil {
		return nil, err
	}
	ack, err := u.expectCP()
	if err != nil {
		return nil, err
	}
	if ack.Type != sms.CPAck || ack.TI != ti || !ack.ToOrig {
		return nil, fmt.Errorf("expected CP-ACK for TI %d, got %s TI %d", ti, ack.Name(), ack.TI)
	}
	data, err := u.expectCP()
	if err != nil {
		return nil, err
	}
	if data.Type != sms.CPData || data.TI != ti {
		return nil, fmt.Errorf("expected CP-DATA with the RP answer, got %s", data.Name())
	}
	if err := u.sendCP(&sms.CP{TI: ti, Type: sms.CPAck}); err != nil {
		return nil, err
	}
	rp, err := sms.ParseRP(data.RPDU)
	if err != nil {
		return nil, err
	}
	if rp.MR != mr {
		return nil, fmt.Errorf("RP answer for MR %d, sent %d", rp.MR, mr)
	}
	return rp, nil
}

// mtSMS receives a mobile terminated message and answers it with an
// RP-ACK, or an RP-ERROR with the given cause.
func (u *ueSim) mtSMS(errCause uint8) (*sms.RP, error) {
	data, err := u.expectCP()
	if err != nil {
		return nil, err
	}
	if data.Type != sms.CPData || data.ToOrig {
		return nil, fmt.Errorf("expected network CP-DATA, got %s", data.Name())
	}
	rp, err := sms.ParseRP(data.RPDU)
	if err != nil || rp.MTI != sms.RPDataN || !bytes.Equal(rp.UserData, labDeliver) || sms.Digits(rp.OA) != labSC {
		return nil, fmt.Errorf("RP-DATA %+v %v", rp, err)
	}
	if err := u.sendCP(&sms.CP{TI: data.TI, ToOrig: true, Type: sms.CPAck}); err != nil {
		return nil, err
	}
	ans := &sms.RP{MTI: sms.RPAckMS, MR: rp.MR}
	if errCause != 0 {
		ans = &sms.RP{MTI: sms.RPErrorMS, MR: rp.MR, Cause: errCause, UserData: labDeliverReport}
	}
	if err := u.sendCP(&sms.CP{TI: data.TI, ToOrig: true, Type: sms.CPData, RPDU: ans.Marshal()}); err != nil {
		return nil, err
	}
	ack, err := u.expectCP()
	if err != nil {
		return nil, err
	}
	if ack.Type != sms.CPAck || ack.TI != data.TI {
		return nil, fmt.Errorf("expected CP-ACK for the RP answer, got %s", ack.Name())
	}
	return rp, nil
}

// runSGd exercises SMS in MME against the SMS centre stub.
func runSGd(s *stepper, enb *enbSim, prefix string, smsc *smscStub) {
	u := newUE(imsiN(prefix, 60), key(testK), key(testOPc))
	if !s.step("SGd: SMS centre connected (CER/CEA advertising SGd)", func() error { return smsc.ready(15 * time.Second) }) {
		return
	}
	if !s.step("SGd: combined attach accepted as \"SMS only\" (SMS in MME)", func() error {
		if err := u.attach(enb, "internet"); err != nil {
			return err
		}
		if u.attachResult != 2 || u.addUpdate != 2 || len(u.lai) != 5 {
			return fmt.Errorf("attach result %d, additional update result %d, LAI %x", u.attachResult, u.addUpdate, u.lai)
		}
		return nil
	}) {
		return
	}
	s.step("SGd: MO SMS -> MO-Forward-Short-Message -> RP-ACK with submit report", func() error {
		rp, err := u.moSMS(0, 7, (&sms.RP{MTI: sms.RPDataMS, MR: 7, DA: sms.Address(labSC), UserData: labSubmit}).Marshal())
		if err != nil {
			return err
		}
		ofr, err := smsc.awaitMO(2 * time.Second)
		if err != nil {
			return err
		}
		if !bytes.Equal(ofr.Find(diameter.AVPSMRPUI, diameter.Vendor3GPP).Data, labSubmit) ||
			!bytes.Equal(ofr.Find(diameter.AVPSCAddress, diameter.Vendor3GPP).Data, ident2TBCD(labSC)) {
			return errors.New("OFR does not carry the submitted TPDU and service centre")
		}
		if rp.MTI != sms.RPAckN || !bytes.Equal(rp.UserData, labSubmitReport) {
			return fmt.Errorf("expected RP-ACK with the submit report, got %s %x", rp.Name(), rp.UserData)
		}
		return nil
	})
	s.step("SGd: MO SMS rejected by the SMS centre -> RP-ERROR", func() error {
		smsc.mu.Lock()
		smsc.fail = diameter.ErrorSMDeliveryFailure
		smsc.mu.Unlock()
		rp, err := u.moSMS(1, 8, (&sms.RP{MTI: sms.RPDataMS, MR: 8, DA: sms.Address(labSC), UserData: labSubmit}).Marshal())
		if err != nil {
			return err
		}
		if _, err := smsc.awaitMO(time.Second); err != nil {
			return err
		}
		if rp.MTI != sms.RPErrorN || rp.Cause != sms.RPUnassignedNumber {
			return fmt.Errorf("expected RP-ERROR cause 1, got %s cause %d", rp.Name(), rp.Cause)
		}
		return nil
	})
	s.step("SGd: MT SMS to a connected UE -> RP-ACK -> TFA success", func() error {
		done := make(chan error, 1)
		go func() { _, err := u.mtSMS(0); done <- err }()
		a, err := smsc.sendMT(u.imsi, 10*time.Second)
		if err != nil {
			return err
		}
		if err := <-done; err != nil {
			return err
		}
		if code, exp := answerCode(a); code != diameter.Success || exp {
			return fmt.Errorf("TFA result %d (experimental %v)", code, exp)
		}
		return nil
	})
	s.step("SGd: MT SMS to an idle UE -> paging -> SERVICE REQUEST -> delivered", func() error {
		if err := u.release(); err != nil {
			return err
		}
		type res struct {
			a   *diameter.Message
			err error
		}
		ans := make(chan res, 1)
		go func() { a, err := smsc.sendMT(u.imsi, 20*time.Second); ans <- res{a, err} }()
		e, err := u.awaitPaging()
		if err != nil {
			return err
		}
		if err := u.serviceRequest(e); err != nil {
			return err
		}
		if _, err := u.mtSMS(0); err != nil {
			return err
		}
		r := <-ans
		if r.err != nil {
			return r.err
		}
		if code, exp := answerCode(r.a); code != diameter.Success || exp {
			return fmt.Errorf("TFA result %d (experimental %v)", code, exp)
		}
		return nil
	})
	s.step("SGd: UE memory full -> TFA delivery failure (memory capacity exceeded)", func() error {
		done := make(chan error, 1)
		go func() { _, err := u.mtSMS(sms.RPMemoryExceeded); done <- err }()
		a, err := smsc.sendMT(u.imsi, 10*time.Second)
		if err != nil {
			return err
		}
		if err := <-done; err != nil {
			return err
		}
		code, exp := answerCode(a)
		fc := a.Find(diameter.AVPSMDeliveryFailureCause, diameter.Vendor3GPP)
		if code != diameter.ErrorSMDeliveryFailure || !exp || fc == nil ||
			diameter.Find(fc.Children(), diameter.AVPSMEnumeratedDeliveryFailureCause, diameter.Vendor3GPP).Uint32() != diameter.SMFailMemoryCapacityExceeded {
			return fmt.Errorf("TFA result %d, failure cause %v", code, fc)
		}
		return nil
	})
	s.step("SGd: RP-SMMA (memory available) -> S6a NOTIFY alert -> RP-ACK", func() error {
		rp, err := u.moSMS(2, 9, (&sms.RP{MTI: sms.RPSMMA, MR: 9}).Marshal())
		if err != nil {
			return err
		}
		if rp.MTI != sms.RPAckN {
			return fmt.Errorf("expected RP-ACK, got %s cause %d", rp.Name(), rp.Cause)
		}
		return nil
	})
	s.step("SGd: MT SMS for an unknown subscriber -> user unknown", func() error {
		a, err := smsc.sendMT(imsiN(prefix, 399), 5*time.Second)
		if err != nil {
			return err
		}
		if code, exp := answerCode(a); code != diameter.ErrorUserUnknown || !exp {
			return fmt.Errorf("TFA result %d (experimental %v)", code, exp)
		}
		return nil
	})
	s.step("SGd: detach, then MT SMS -> absent subscriber (IMSI detached)", func() error {
		if err := u.detach(); err != nil {
			return err
		}
		a, err := smsc.sendMT(u.imsi, 5*time.Second)
		if err != nil {
			return err
		}
		code, exp := answerCode(a)
		diag := a.Find(diameter.AVPAbsentUserDiagnosticSM, diameter.Vendor3GPP)
		if code != diameter.ErrorAbsentUser || !exp || diag == nil || diag.Uint32() != diameter.AbsentIMSIDetached {
			return fmt.Errorf("TFA result %d, absent diagnostic %v", code, diag)
		}
		return nil
	})
}
