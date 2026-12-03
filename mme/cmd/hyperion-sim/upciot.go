package main

import (
	"context"
	"fmt"
	"time"

	"lodestarnetworks.co.uk/mme/internal/s1ap"
)

// suspend sends UE CONTEXT SUSPEND REQUEST as the eNodeB would for a UE
// using the user plane CIoT optimisation.
func (u *ueSim) suspend() error {
	if err := u.enb.send(s1ap.UEContextSuspendRequest(u.mmeID, u.enbID), 1); err != nil {
		return err
	}
	_, err := u.expect(isMsg(s1ap.ProcUEContextSuspend, s1ap.Successful), "UEContextSuspendResponse")
	return err
}

// resume sends UE CONTEXT RESUME REQUEST and returns the answer.
func (u *ueSim) resume(mmeID uint32) (*s1ap.PDU, error) {
	if err := u.enb.send(s1ap.UEContextResumeRequest(mmeID, u.enbID), 1); err != nil {
		return nil, err
	}
	return u.expect(func(p *s1ap.PDU) bool { return p.Code == s1ap.ProcUEContextResume && p.Type != s1ap.Initiating },
		"UEContextResume response")
}

// runUPCIoT exercises the user plane CIoT optimisation.
func runUPCIoT(s *stepper, enb *enbSim, prefix string, sgw *sgwStub) {
	u := newUE(imsiN(prefix, 80), key(testK), key(testOPc))
	u.netCap, u.ciot = ueNetCapUPCIoT, ciotOpts{up: true}
	if !s.step("UP CIoT: attach with user plane optimisation (ICS support indicator)", func() error {
		if err := u.attach(enb, "internet"); err != nil {
			return err
		}
		if u.lastICS == nil || !u.lastICS.Has(s1ap.IDUEUserPlaneCIoTSupportIndicator) {
			return fmt.Errorf("INITIAL CONTEXT SETUP REQUEST lacks the UE user plane CIoT support indicator")
		}
		return nil
	}) {
		return
	}
	mmeID := u.mmeID
	s.step("UP CIoT: eNodeB suspends the UE -> access bearers released, S1 kept", func() error {
		before := sgw.stats.rab.Load()
		if err := u.suspend(); err != nil {
			return err
		}
		if sgw.stats.rab.Load() != before+1 {
			return fmt.Errorf("SGW saw no Release Access Bearers for the suspend")
		}
		return nil
	})
	s.step("UP CIoT: downlink data -> paging -> UE CONTEXT RESUME (fresh NH, bearers restored)", func() error {
		before := sgw.stats.mbr.Load()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		go func() { _ = sgw.downlinkData(ctx, u.imsi) }()
		if _, err := u.awaitPaging(); err != nil {
			return err
		}
		rsp, err := u.resume(mmeID)
		if err != nil {
			return err
		}
		if rsp.Type != s1ap.Successful || !rsp.Has(s1ap.IDSecurityContext) {
			return fmt.Errorf("expected UE CONTEXT RESUME RESPONSE with a security context, got %s", rsp.Name())
		}
		if sgw.stats.mbr.Load() != before+1 {
			return fmt.Errorf("SGW saw no Modify Bearer for the resume")
		}
		return nil
	})
	s.step("UP CIoT: resume of an unknown suspended context -> UE CONTEXT RESUME FAILURE", func() error {
		rsp, err := u.resume(mmeID + 7777)
		if err != nil {
			return err
		}
		if rsp.Type != s1ap.Unsuccessful {
			return fmt.Errorf("expected UE CONTEXT RESUME FAILURE, got %s", rsp.Name())
		}
		return nil
	})
	s.step("UP CIoT: suspend again, then a normal SERVICE REQUEST clears the suspended context", func() error {
		if err := u.suspend(); err != nil {
			return err
		}
		return u.serviceRequest(enb)
	})
	s.step("UP CIoT: detach", func() error { return u.detach() })
}
