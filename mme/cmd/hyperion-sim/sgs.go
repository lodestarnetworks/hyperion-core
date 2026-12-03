package main

import (
	"fmt"
	"time"

	"lodestarnetworks.co.uk/mme/internal/nas"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
	"lodestarnetworks.co.uk/mme/internal/sec"
	"lodestarnetworks.co.uk/mme/internal/sgsap"
)

// extendedServiceRequest sends an EXTENDED SERVICE REQUEST for CS fallback:
// as an initial message from idle, or on the S1 connection when connected.
func (u *ueSim) extendedServiceRequest(e *enbSim, serviceType uint8, accept bool, initial bool) error {
	req := nas.NewEMM(nas.ExtServiceRequest).SetU8(nas.FServiceType, serviceType).SetU8(nas.FNASKSI, u.sec.KSI).
		Set(nas.FMTMSI, nas.EncodeMobileIDTMSI(u.guti.MTMSI))
	if serviceType == 1 {
		r := uint8(0)
		if accept {
			r = 1
		}
		req.SetU8(nas.FCSFBResponse, r)
	}
	if !initial {
		return u.sendUL(req, nas.SHTIntegrityCiphered)
	}
	u.connect(e)
	pdu, err := u.sec.Seal(req.MustEncode(false), nas.SHTIntegrity, sec.Uplink)
	if err != nil {
		return err
	}
	st := &s1ap.STMSI{MMEC: u.guti.MMEC, MTMSI: u.guti.MTMSI}
	return e.send(s1ap.InitialUEMessage(u.enbID, pdu, e.tai, e.ecgi, s1ap.RRCMOSignalling, st, nil), 1)
}

// runSGs exercises SGs against the VLR stub: combined attach, SMS both
// ways, CS fallback for terminating and originating calls, and detach.
func runSGs(s *stepper, enb *enbSim, prefix string, vlr *vlrStub) {
	deadline := time.Now().Add(5 * time.Second)
	for !vlr.up() && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	u := newUE(imsiN(prefix, 50), key(testK), key(testOPc))
	if !s.step("Combined EPS/IMSI attach (SGs location update, TMSI)", func() error {
		if err := u.attach(enb, "internet"); err != nil {
			return err
		}
		if u.attachResult != 2 || u.lai == nil || u.tmsi == 0 {
			return fmt.Errorf("attach result %d, LAI %x, TMSI %08x: CS registration missing", u.attachResult, u.lai, u.tmsi)
		}
		if _, err := vlr.await(sgsap.TMSIReallocComplete, 2*time.Second); err != nil {
			return err
		}
		return nil
	}) {
		return
	}
	s.step("MO SMS over SGs (uplink and downlink unitdata)", func() error {
		cp := []byte{0x09, 0x01, 0x02, 0x06, 0x01} // CP-DATA carrying RP-SMMA
		if err := u.sendUL(nas.NewEMM(nas.ULNASTransport).Set(nas.FNASContainer, cp), nas.SHTIntegrityCiphered); err != nil {
			return err
		}
		m, err := vlr.await(sgsap.UplinkUnitdata, 2*time.Second)
		if err != nil {
			return err
		}
		if string(m.Get(sgsap.IENASContainer)) != string(cp) {
			return fmt.Errorf("VLR got %x, UE sent %x", m.Get(sgsap.IENASContainer), cp)
		}
		dl, err := u.expectNAS(nas.DLNASTransport)
		if err != nil {
			return err
		}
		if c := dl.Get(nas.FNASContainer); len(c) != 2 || c[1] != 0x04 {
			return fmt.Errorf("expected CP-ACK, got %x", c)
		}
		return nil
	})
	s.step("MT SMS: VLR paging -> SERVICE REQUEST -> downlink unitdata", func() error {
		if err := u.release(); err != nil {
			return err
		}
		if err := vlr.page(u.imsi, sgsap.ServiceSMS); err != nil {
			return err
		}
		e, err := u.awaitPaging()
		if err != nil {
			return err
		}
		if err := u.serviceRequest(e); err != nil {
			return err
		}
		if m, err := vlr.await(sgsap.ServiceRequest, 2*time.Second); err != nil {
			return err
		} else if s, _ := m.U8(sgsap.IEServiceIndicator); s != sgsap.ServiceSMS {
			return fmt.Errorf("service indicator %d", s)
		}
		_, err = u.expectNAS(nas.DLNASTransport)
		return err
	})
	s.step("MT CS fallback for a connected UE (CS service notification)", func() error {
		if err := vlr.page(u.imsi, sgsap.ServiceCS); err != nil {
			return err
		}
		n, err := u.expectNAS(nas.CSServiceNotification)
		if err != nil {
			return err
		}
		if n.Get(nas.FCLI) == nil {
			return fmt.Errorf("CS service notification without calling line identity")
		}
		if err := u.extendedServiceRequest(u.enb, 1, true, false); err != nil {
			return err
		}
		mod, err := u.expect(isMsg(s1ap.ProcUEContextModification, s1ap.Initiating), "UEContextModificationRequest")
		if err != nil {
			return err
		}
		if mod.Get(s1ap.IDCSFallbackIndicator) == nil {
			return fmt.Errorf("UE context modification without CS fallback indicator")
		}
		if _, err := vlr.await(sgsap.ServiceRequest, 2*time.Second); err != nil {
			return err
		}
		if err := u.enb.send(s1ap.New(s1ap.Successful, s1ap.ProcUEContextModification, s1ap.Reject).
			Add(s1ap.IDMMEUES1APID, s1ap.Ignore, s1ap.EncMMEUEID(u.mmeID)).
			Add(s1ap.IDENBUES1APID, s1ap.Ignore, s1ap.EncENBUEID(u.enbID)), 1); err != nil {
			return err
		}
		return u.enb.send(s1ap.UEContextReleaseRequest(u.mmeID, u.enbID,
			s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNCSFallbackTriggered}), 1)
	})
	s.step("MO CS fallback from idle (ICS with CS fallback indicator)", func() error {
		if err := u.awaitRelease(); err != nil {
			return err
		}
		if err := u.extendedServiceRequest(enb, 0, false, true); err != nil {
			return err
		}
		ics, err := u.expect(isMsg(s1ap.ProcInitialContextSetup, s1ap.Initiating), "InitialContextSetupRequest")
		if err != nil {
			return err
		}
		if ics.Get(s1ap.IDCSFallbackIndicator) == nil {
			return fmt.Errorf("ICS without CS fallback indicator")
		}
		erabs, _ := s1ap.DecERABList(ics.Get(s1ap.IDERABToBeSetupListCtxtSUReq), s1ap.KindSetupCtxtReq)
		return u.icsResponse(erabs)
	})
	s.step("Combined detach (IMSI detach indication to VLR)", func() error {
		req := nas.NewEMM(nas.DetachRequest).SetU8(nas.FDetachType, 3).SetU8(nas.FNASKSI, u.sec.KSI).
			Set(nas.FEPSMobileID, nas.EncodeEPSMobileIDGUTI(u.guti))
		if err := u.sendUL(req, nas.SHTIntegrityCiphered); err != nil {
			return err
		}
		if _, err := u.expectNAS(nas.DetachAccept); err != nil {
			return err
		}
		if _, err := vlr.await(sgsap.IMSIDetachIndication, 2*time.Second); err != nil {
			return err
		}
		return u.awaitRelease()
	})
}
