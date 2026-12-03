package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"time"

	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
)

// runPool exercises an MME pool: MME A and MME B share the SGW and HSS and
// UEs move between them by idle-mode TAU (S10 context transfer), attach
// with the other MME's GUTI (S10 identification) and S1 handover with MME
// relocation (S10 forward relocation).
func runPool(ctx context.Context, mmeA, mmeB net.IP, port int, plmn ident.PLMN, prefix string, sgw, sgw2 *sgwStub, amf *amfStub, log *slog.Logger) int {
	fmt.Printf("Hyperion MME pool test: MME A %s, MME B %s (SGW stub %s)\n\n", mmeA, mmeB, sgw.conn.LocalAddr())
	s := &stepper{w: os.Stdout}
	var enbA, enbB *enbSim
	if !s.step("eNB-A (TAC 1) S1 SETUP with MME A", func() (err error) {
		enbA, err = dialENB(mmeA, port, "pool-enb-a", 0x1a001, plmn, 1, net.IPv4(127, 0, 1, 11), log)
		return
	}) || !s.step("eNB-B (TAC 201) S1 SETUP with MME B", func() (err error) {
		enbB, err = dialENB(mmeB, port, "pool-enb-b", 0x1b001, plmn, 201, net.IPv4(127, 0, 1, 12), log)
		return
	}) {
		return 1
	}
	defer enbA.close()
	defer enbB.close()

	// With a second SGW, MME B anchors its UEs there: moves from A relocate
	// the sessions (SGW change) and the first SGW releases only its side.
	sgwOf := func(u *ueSim) *sgwStub {
		if sgw2 != nil && sgw2.session(u.imsi) != nil {
			return sgw2
		}
		return sgw
	}
	servedBy := func(u *ueSim, want net.IP) error {
		g := sgwOf(u)
		sess := g.session(u.imsi)
		if sess == nil {
			return fmt.Errorf("SGW has no session for %s", u.imsi)
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		if !sess.mmeAddr.IP.Equal(want) {
			return fmt.Errorf("SGW still signals %s for %s, want %s", sess.mmeAddr.IP, u.imsi, want)
		}
		if sgw2 != nil && want.Equal(mmeB) && g != sgw2 {
			return fmt.Errorf("session for %s not relocated to MME B's SGW", u.imsi)
		}
		return nil
	}
	oldReleased := func(u *ueSim) error {
		if sgw2 == nil {
			return nil
		}
		deadline := time.Now().Add(4 * time.Second)
		for sgw.session(u.imsi) != nil {
			if time.Now().After(deadline) {
				return fmt.Errorf("old SGW still holds a session for %s", u.imsi)
			}
			time.Sleep(50 * time.Millisecond)
		}
		return nil
	}
	pageAt := func(u *ueSim, e *enbSim) error {
		if err := sgwOf(u).downlinkData(ctx, u.imsi); err != nil {
			return err
		}
		got, err := u.awaitPaging()
		if err != nil {
			return err
		}
		if got != e {
			return fmt.Errorf("paged via %s, want %s", got.name, e.name)
		}
		return u.serviceRequest(e)
	}

	s.step("SON transfer eNB-A -> eNB-B across the pool (Configuration Transfer Tunnel)", func() error {
		return sonTransfer(enbA, enbB)
	})

	// UE 1: idle-mode TAU into MME B's area (Context Request/Response/Ack).
	u1 := newUE(imsiN(prefix, 1), key(testK), key(testOPc))
	var oldMMEC uint8
	if s.step("UE-1 attach at MME A", func() error {
		if err := u1.attach(enbA, "internet"); err != nil {
			return err
		}
		oldMMEC = u1.guti.MMEC
		return u1.release()
	}) {
		s.step("UE-1 idle TAU at MME B (S10 context transfer, ULR, CLR to A)", func() error {
			if err := u1.tau(enbB); err != nil {
				return err
			}
			if u1.guti.MMEC == oldMMEC {
				return fmt.Errorf("GUTI still from MMEC %d", oldMMEC)
			}
			time.Sleep(100 * time.Millisecond)
			if err := servedBy(u1, mmeB); err != nil {
				return err
			}
			return oldReleased(u1)
		})
		s.step("UE-1 downlink data -> paged by MME B -> SERVICE REQUEST", func() error {
			return pageAt(u1, enbB)
		})
		s.step("UE-1 detach at MME B", func() error { return u1.detach() })
	}

	// UE 2: S1 handover from eNB-A (MME A) to eNB-B (MME B).
	u2 := newUE(imsiN(prefix, 2), key(testK), key(testOPc))
	if s.step("UE-2 attach at MME A", func() error { return u2.attach(enbA, "internet") }) {
		ok := s.step("UE-2 S1 handover A -> B (Forward Relocation, NH/NCC=1)", func() error {
			if err := u2.s1HandoverNCC(enbB, 1); err != nil {
				return err
			}
			time.Sleep(100 * time.Millisecond)
			if err := servedBy(u2, mmeB); err != nil {
				return err
			}
			return oldReleased(u2)
		})
		if ok {
			s.step("UE-2 TAU after handover (ULR at MME B, new GUTI)", func() error {
				old := u2.guti.MMEC
				if err := u2.tauConnected(); err != nil {
					return err
				}
				if u2.guti.MMEC == old {
					return fmt.Errorf("GUTI not reallocated by MME B")
				}
				return nil
			})
			s.step("UE-2 release, paging and SERVICE REQUEST at MME B", func() error {
				if err := u2.release(); err != nil {
					return err
				}
				return pageAt(u2, enbB)
			})
			s.step("UE-2 detach at MME B", func() error { return u2.detach() })
		}
	}

	// UE 3: attach at MME B with MME A's GUTI (Identification Request).
	u3 := newUE(imsiN(prefix, 3), key(testK), key(testOPc))
	if s.step("UE-3 attach at MME A, then idle", func() error {
		if err := u3.attach(enbA, "internet"); err != nil {
			return err
		}
		return u3.release()
	}) {
		if s.step("UE-3 attach at MME B with A's GUTI (S10 identification)", func() error {
			if err := u3.attachGUTI(enbB, "internet"); err != nil {
				return err
			}
			time.Sleep(150 * time.Millisecond)
			return servedBy(u3, mmeB)
		}) {
			s.step("UE-3 detach at MME B", func() error { return u3.detach() })
		}
	}
	if amf != nil {
		runN26(ctx, s, mmeA, enbA, plmn, prefix, sgw, amf, servedBy, pageAt)
	}
	fmt.Printf("\n%d passed, %d failed (SGW saw %d MME changes, %d SGW-only releases)\n", s.passed, s.failed,
		sgw.stats.mmeChanges.Load(), sgw.stats.dsrLocal.Load())
	if s.failed > 0 {
		return 1
	}
	return 0
}

// runN26 exercises EPS-5GS interworking with the AMF stub against MME A:
// idle and connected mobility in both directions.
func runN26(ctx context.Context, s *stepper, mmeA net.IP, enbA *enbSim, plmn ident.PLMN, prefix string, sgw *sgwStub,
	amf *amfStub, servedBy func(*ueSim, net.IP) error, pageAt func(*ueSim, *enbSim) error) {
	mme := &net.UDPAddr{IP: mmeA, Port: 2123}
	native := func(u *ueSim) error {
		if u.guti.MMEGI != 32769 {
			return fmt.Errorf("UE still has a mapped GUTI (MMEGI %04x)", u.guti.MMEGI)
		}
		return nil
	}
	sgwReleased := func(u *ueSim) error {
		deadline := time.Now().Add(5 * time.Second)
		for sgw.session(u.imsi) != nil {
			if time.Now().After(deadline) {
				return fmt.Errorf("SGW session for %s not released", u.imsi)
			}
			time.Sleep(50 * time.Millisecond)
		}
		return nil
	}

	u4 := newUE(imsiN(prefix, 4), key(testK), key(testOPc))
	amf.register5G(u4, plmn, 4)
	if s.step("UE-4 5GS->EPS idle: TAU with mapped GUTI (N26 context, SGW selected)", func() error {
		if err := u4.tau(enbA); err != nil {
			return err
		}
		if err := native(u4); err != nil {
			return err
		}
		time.Sleep(100 * time.Millisecond)
		return servedBy(u4, mmeA)
	}) {
		s.step("UE-4 downlink data -> paging -> SERVICE REQUEST", func() error { return pageAt(u4, enbA) })
		s.step("UE-4 detach", func() error { return u4.detach() })
	}

	u5 := newUE(imsiN(prefix, 5), key(testK), key(testOPc))
	if s.step("UE-5 attach at MME A, then idle", func() error {
		if err := u5.attach(enbA, "internet"); err != nil {
			return err
		}
		return u5.release()
	}) {
		s.step("UE-5 EPS->5GS idle: AMF context request, SGW-only release", func() error {
			if _, err := amf.fetchContext(ctx, mme, u5); err != nil {
				return err
			}
			return sgwReleased(u5)
		})
	}

	u6 := newUE(imsiN(prefix, 6), key(testK), key(testOPc))
	if s.step("UE-6 attach at MME A", func() error { return u6.attach(enbA, "internet") }) {
		s.step("UE-6 EPS->5GS handover (NG-RAN target, N26 relocation)", func() error {
			tgt := s1ap.TargetNGRAN{PLMN: plmn, GNBID: 0x2abcd, GNBBits: 22, TAIPLMN: plmn, TAC: 0xc9}
			if err := enbA.send(s1ap.HandoverRequiredTo5GS(u6.mmeID, u6.enbID, s1ap.Cause{Group: s1ap.CauseRadioNetwork,
				Value: s1ap.RNS1IntraSystemHOTriggered}, tgt, true, sourceToNGRANContainer(enbA, plmn, 0x2abcd<<14|1)), 1); err != nil {
				return err
			}
			cmd, err := u6.expect(isMsg(s1ap.ProcHandoverPreparation, s1ap.Successful), "HandoverCommand")
			if err != nil {
				return err
			}
			if t, _ := s1ap.DecHandoverType(cmd.Get(s1ap.IDHandoverType)); t != s1ap.HOEPSTo5GS {
				return fmt.Errorf("handover command type %d, want eps-to-5gs", t)
			}
			erabs := []s1ap.ERAB{{ID: u6.pdnEBI}}
			st := s1ap.New(s1ap.Initiating, s1ap.ProcENBStatusTransfer, s1ap.Ignore).
				Add(s1ap.IDMMEUES1APID, s1ap.Reject, s1ap.EncMMEUEID(u6.mmeID)).Add(s1ap.IDENBUES1APID, s1ap.Reject, s1ap.EncENBUEID(u6.enbID)).
				Add(s1ap.IDENBStatusTransferTransparentContainer, s1ap.Reject, statusTransferContainer(erabs))
			if err := enbA.send(st, 1); err != nil {
				return err
			}
			if _, err := amf.await(gtpv2.ForwardAccessContextNotification, 3*time.Second); err != nil {
				return err
			}
			if err := amf.completeHandover(ctx, mme); err != nil {
				return err
			}
			if err := u6.awaitRelease(); err != nil {
				return fmt.Errorf("source release: %w", err)
			}
			return sgwReleased(u6)
		})
	}

	u7 := newUE(imsiN(prefix, 7), key(testK), key(testOPc))
	amf.register5G(u7, plmn, 7)
	if s.step("UE-7 5GS->EPS handover (N26 Forward Relocation, SGW selected)", func() error {
		nh := make([]byte, 32)
		nh[0] = 0x42
		type result struct {
			rsp *gtpv2.Message
			err error
		}
		done := make(chan result, 1)
		go func() {
			rsp, err := amf.relocateToEPS(ctx, mme, u7, enbA, nh, 2)
			done <- result{rsp, err}
		}()
		var req *s1ap.PDU
		select {
		case req = <-enbA.hoReq:
		case <-time.After(u7.timeout):
			return fmt.Errorf("target eNB got no HANDOVER REQUEST")
		}
		if t, _ := s1ap.DecHandoverType(req.Get(s1ap.IDHandoverType)); t != s1ap.HOFivegsToEPS {
			return fmt.Errorf("handover request type %d, want fivegs-to-eps", t)
		}
		ncc, gotNH, err := s1ap.DecSecurityContext(req.Get(s1ap.IDSecurityContext))
		if err != nil || ncc != 2 || gotNH[0] != 0x42 {
			return fmt.Errorf("security context NCC %d / NH %x: %v", ncc, gotNH[:2], err)
		}
		newMME, _ := req.MMEUEID()
		erabs, err := s1ap.DecERABList(req.Get(s1ap.IDERABToBeSetupListHOReq), s1ap.KindHOReq)
		if err != nil || len(erabs) == 0 {
			return fmt.Errorf("HO request E-RABs: %v", err)
		}
		newID := enbA.attachUE(u7)
		var adm []s1ap.ERAB
		for _, r := range erabs {
			adm = append(adm, s1ap.ERAB{ID: r.ID, Addr: ident.IPBytes(enbA.ip), TEID: enbA.teid.Add(1)})
		}
		if err := enbA.send(s1ap.HandoverRequestAcknowledge(newMME, newID, adm, targetToSourceContainer()), 1); err != nil {
			return err
		}
		r := <-done
		if r.err != nil {
			return r.err
		}
		if c := r.rsp.Find(gtpv2.IECause, 0).U8(); c != gtpv2.CauseAccepted {
			return fmt.Errorf("forward relocation response cause %d", c)
		}
		u7.enb, u7.enbID, u7.mmeID = enbA, newID, newMME
		if err := enbA.send(s1ap.HandoverNotify(newMME, newID, enbA.ecgi, enbA.tai), 1); err != nil {
			return err
		}
		if _, err := amf.await(gtpv2.ForwardRelocationCompleteNotification, 3*time.Second); err != nil {
			return err
		}
		time.Sleep(100 * time.Millisecond)
		return servedBy(u7, mmeA)
	}) {
		s.step("UE-7 TAU after arriving from 5GS (ULR, native GUTI)", func() error {
			if err := u7.tauConnected(); err != nil {
				return err
			}
			return native(u7)
		})
		s.step("UE-7 release, paging and SERVICE REQUEST", func() error {
			if err := u7.release(); err != nil {
				return err
			}
			return pageAt(u7, enbA)
		})
		s.step("UE-7 detach", func() error { return u7.detach() })
	}
}
