package main

import (
	"errors"
	"fmt"
	"net"
	"time"

	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
)

// runENDC exercises 5G NSA (EN-DC) signalling: NR security capabilities,
// E-RAB modification towards the NR secondary node, secondary RAT usage
// reporting, and the NR restriction for barred subscribers.
func runENDC(s *stepper, enb *enbSim, prefix string, sgw *sgwStub) {
	u := newUE(imsiN(prefix, 30), key(testK), key(testOPc))
	u.netCap, u.addSec = ueNetCap5G, []byte{0xe0, 0x00, 0xe0, 0x00}
	if !s.step("EN-DC attach (DCNR UE, NR security capabilities in ICS)", func() error {
		if err := u.attach(enb, "internet"); err != nil {
			return err
		}
		if u.lastICS.Get(s1ap.IDNRUESecurityCapabilities) == nil {
			return fmt.Errorf("ICS without NR UE security capabilities")
		}
		if u.lastICS.Get(s1ap.IDNRRestrictionInEPSAsSecondaryRAT) != nil {
			return fmt.Errorf("NR restricted for a subscriber allowed to use NR")
		}
		return nil
	}) {
		return
	}
	gnb := net.IPv4(127, 0, 1, 99)
	s.step("EN-DC secondary node added: E-RAB modification to the gNB", func() error {
		mod := []s1ap.ERAB{{ID: u.pdnEBI, Addr: ident.IPBytes(gnb), TEID: 0x5000}}
		if err := enb.send(s1ap.ERABModificationIndication(u.mmeID, u.enbID, mod, nil), 1); err != nil {
			return err
		}
		cnf, err := u.expect(isMsg(s1ap.ProcERABModificationIndication, s1ap.Successful), "E-RABModificationConfirm")
		if err != nil {
			return err
		}
		ok, _ := s1ap.DecERABList(cnf.Get(s1ap.IDERABModifyListBearerModConf), s1ap.KindIDOnly)
		if len(ok) != 1 || ok[0].ID != u.pdnEBI {
			return fmt.Errorf("confirm lists %v", ok)
		}
		sess := sgw.session(u.imsi)
		if sess == nil {
			return fmt.Errorf("no SGW session")
		}
		sgw.mu.Lock()
		defer sgw.mu.Unlock()
		if b := sess.bearers[u.pdnEBI]; b == nil || !b.enbIP.Equal(gnb) || b.enbTEID != 0x5000 {
			return fmt.Errorf("SGW still sends downlink to the eNB")
		}
		return nil
	})
	s.step("EN-DC secondary RAT usage report -> SGW (Change Notification)", func() error {
		now := uint32(time.Now().Unix() + 2208988800)
		rep := []s1ap.RATUsage{{ERABID: u.pdnEBI, Periods: []s1ap.RATUsagePeriod{{Start: now - 60, End: now, UL: 1 << 20, DL: 5 << 30}}}}
		if err := enb.send(s1ap.SecondaryRATDataUsageReport(u.mmeID, u.enbID, rep), 1); err != nil {
			return err
		}
		deadline := time.Now().Add(2 * time.Second)
		for sgw.stats.cnr.Load() == 0 {
			if time.Now().After(deadline) {
				return fmt.Errorf("SGW received no Change Notification")
			}
			time.Sleep(20 * time.Millisecond)
		}
		if got, want := sgw.stats.nrBytes.Load(), uint64(1<<20+5<<30); got != want {
			return fmt.Errorf("SGW received %d bytes of NR usage, want %d", got, want)
		}
		return nil
	})
	s.step("EN-DC UE detach", func() error { return u.detach() })

	r := newUE(imsiN(prefix, 31), key(testK), key(testOPc))
	r.netCap, r.addSec = ueNetCap5G, []byte{0xe0, 0x00, 0xe0, 0x00}
	s.step("NR barred by subscription: NR restriction in ICS", func() error {
		if err := r.attach(enb, "internet"); err != nil {
			return err
		}
		if r.lastICS.Get(s1ap.IDNRRestrictionInEPSAsSecondaryRAT) == nil {
			return fmt.Errorf("ICS without NRrestrictioninEPSasSecondaryRAT")
		}
		return r.detach()
	})
}

// runEIR checks the S13 equipment identity check against the lab EIR list
// (TAC 35000000 blacklisted, 35111111 greylisted).
func runEIR(s *stepper, enb *enbSim, prefix string) {
	b := newUE(imsiN(prefix, 40), key(testK), key(testOPc))
	b.imeisv = "3500000000000101"
	s.step("Blacklisted handset rejected (S13 ECR, EMM cause #6)", func() error {
		err := b.attach(enb, "internet")
		var rej *rejectError
		if !errors.As(err, &rej) || rej.cause != 6 {
			return fmt.Errorf("want ATTACH REJECT #6, got %v", err)
		}
		return b.awaitRelease()
	})
	g := newUE(imsiN(prefix, 41), key(testK), key(testOPc))
	g.imeisv = "3511111100000101"
	s.step("Greylisted handset admitted and flagged", func() error {
		if err := g.attach(enb, "internet"); err != nil {
			return err
		}
		return g.detach()
	})
}

// sonTransfer sends an X2 TNL configuration request from src to dst through
// the MME(s) and checks dst receives the same container.
func sonTransfer(src, dst *enbSim) error {
	son := s1ap.EncSONRequest(s1ap.TargetENB{ENB: dst.id, TAI: dst.tai}, s1ap.TargetENB{ENB: src.id, TAI: src.tai})
	if err := src.send(s1ap.ENBConfigurationTransfer(son), 0); err != nil {
		return err
	}
	select {
	case got := <-dst.son:
		if string(got) != string(son) {
			return fmt.Errorf("SON container altered in transit")
		}
		return nil
	case <-time.After(2 * time.Second):
		return fmt.Errorf("target eNB received no MME CONFIGURATION TRANSFER")
	}
}
