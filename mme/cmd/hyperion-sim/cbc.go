package main

import (
	"fmt"
	"net"
	"time"

	"lodestarnetworks.co.uk/mme/internal/aper"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/pws"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
	"lodestarnetworks.co.uk/mme/internal/sctp"
)

// cbcRequest sends an SBc-AP request to the MME and returns the response.
func cbcRequest(c *sctp.Conn, p *s1ap.PDU) (*s1ap.PDU, error) {
	if _, err := c.WriteMsg(p.Encode(), 0, 24); err != nil {
		return nil, err
	}
	buf := make([]byte, 8192)
	done := make(chan error, 1)
	var n int
	go func() {
		var err error
		n, _, err = c.ReadMsg(buf)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			return nil, err
		}
	case <-time.After(3 * time.Second):
		return nil, fmt.Errorf("no SBc-AP response")
	}
	return s1ap.Decode(buf[:n])
}

func sbcCause(p *s1ap.PDU) int64 {
	v, err := aper.NewReader(p.Get(1)).GetConstrained(0, 255)
	if err != nil {
		return -1
	}
	return v
}

// runPWS acts as a Cell Broadcast Centre: an EU-Alert (CMAS) warning over
// SBc-AP is relayed to the eNB as WRITE-REPLACE WARNING, then killed.
func runPWS(s *stepper, mmeIP net.IP, enb *enbSim) {
	var c *sctp.Conn
	if !s.step("CBC SBc-AP association (SCTP port 29168, PPID 24)", func() (err error) {
		c, err = sctp.Dial(nil, mmeIP, 29168, sctp.Config{OutStreams: 2, InStreams: 2}, 3*time.Second)
		return
	}) {
		return
	}
	defer c.Close()
	const msgID = 4370
	serial := pws.SerialNumber(pws.ScopeTA, 7, 0)
	s.step("EU-Alert via SBc-AP -> WRITE-REPLACE WARNING to eNB", func() error {
		dcs, content, err := pws.Content("Hyperion lab test alert: no action needed.")
		if err != nil {
			return err
		}
		var tl aper.Writer
		tl.PutSize(1, 1, 65535, false)
		tl.PutBit(false)
		s1ap.PutTAI(&tl, ident.TAI{PLMN: enb.tai.PLMN, TAC: enb.tai.TAC})
		var rep, nb, dc, wc aper.Writer
		rep.PutConstrained(30, 0, 131071)
		nb.PutConstrained(0, 0, 65535)
		dc.PutBitString([]byte{dcs}, 8, 8, 8, false)
		wc.PutOctetString(content, 1, 9600, false)
		req := s1ap.New(s1ap.Initiating, 0, s1ap.Reject).
			Add(5, s1ap.Reject, s1ap.EncBit16(msgID)).Add(11, s1ap.Reject, s1ap.EncBit16(serial)).
			Add(14, s1ap.Reject, tl.Finish()).Add(10, s1ap.Reject, rep.Finish()).Add(7, s1ap.Reject, nb.Finish()).
			Add(3, s1ap.Ignore, dc.Finish()).Add(16, s1ap.Ignore, wc.Finish()).Add(20, s1ap.Reject, []byte{0})
		rsp, err := cbcRequest(c, req)
		if err != nil {
			return err
		}
		if cause := sbcCause(rsp); rsp.Type != s1ap.Successful || cause != 0 {
			return fmt.Errorf("write-replace warning response cause %d", cause)
		}
		select {
		case w := <-enb.warnings:
			if w.Code != s1ap.ProcWriteReplaceWarning {
				return fmt.Errorf("eNB got %s", w.Name())
			}
			if id, _ := s1ap.DecBit16(w.Get(s1ap.IDMessageIdentifier)); id != msgID {
				return fmt.Errorf("eNB got message identifier %d", id)
			}
			if w.Get(s1ap.IDConcurrentWarningMessageIndicator) == nil || w.Get(s1ap.IDWarningMessageContents) == nil {
				return fmt.Errorf("warning request without CMAS content")
			}
		case <-time.After(2 * time.Second):
			return fmt.Errorf("eNB received no WRITE-REPLACE WARNING")
		}
		return nil
	})
	s.step("Stop warning via SBc-AP -> KILL to eNB", func() error {
		req := s1ap.New(s1ap.Initiating, 1, s1ap.Reject).
			Add(5, s1ap.Reject, s1ap.EncBit16(msgID)).Add(11, s1ap.Reject, s1ap.EncBit16(serial))
		rsp, err := cbcRequest(c, req)
		if err != nil {
			return err
		}
		if cause := sbcCause(rsp); cause != 0 {
			return fmt.Errorf("stop warning response cause %d", cause)
		}
		select {
		case w := <-enb.warnings:
			if w.Code != s1ap.ProcKill {
				return fmt.Errorf("eNB got %s, want KILL", w.Name())
			}
		case <-time.After(2 * time.Second):
			return fmt.Errorf("eNB received no KILL")
		}
		return nil
	})
}
