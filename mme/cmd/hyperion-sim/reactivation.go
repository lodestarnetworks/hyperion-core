package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"time"

	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/nas"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
)

// Request linked-PDN reactivation as the SGW, then retire its PDN on the
// matching Delete Bearer Response. The owning S11 tunnel is shared by both APNs.
func (s *sgwStub) releaseLinked(ctx context.Context, imsi string, ebi uint8) error {
	sess := s.session(imsi)
	if sess == nil {
		return fmt.Errorf("no SGW session to reactivate")
	}
	reply, err := s.conn.Request(ctx, sess.mmeAddr, gtpv2.New(gtpv2.DeleteBearerRequest, sess.mmeTEID, true, gtpv2.Cause(8), gtpv2.EBI(0, ebi)))
	if err != nil {
		return err
	}
	if reply.Type != gtpv2.DeleteBearerResponse || reply.TEID != sess.sgwTEID || reply.Find(gtpv2.IECause, 0).U8() != gtpv2.CauseAccepted || reply.Find(gtpv2.IEEBI, 0).U8() != ebi {
		return fmt.Errorf("SGW received unexpected response for EBI %d (cause %d)", ebi, reply.Find(gtpv2.IECause, 0).U8())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(sess.pdns, ebi)
	delete(sess.bearers, ebi)
	if len(sess.pdns) == 0 {
		delete(s.byTEID, sess.sgwTEID)
		delete(s.byIMSI, imsi)
	}
	return nil
}

func (u *ueSim) protectedCommand(want uint8) (*nas.Message, error) {
	for {
		p, err := u.expect(isMsg(s1ap.ProcDownlinkNASTransport, s1ap.Initiating), "protected NAS command")
		if err != nil {
			return nil, err
		}
		raw := p.NASPDU()
		if len(raw) == 0 || nas.SecurityHeaderType(raw) == nas.SHTPlain || u.sec == nil || u.sec.IntAlg == 0 {
			return nil, fmt.Errorf("NAS command lacks integrity protection")
		}
		m, err := u.openDL(raw)
		if err != nil {
			return nil, err
		}
		if m.Type == nas.EMMInformation {
			continue
		}
		if m.Type != want {
			return nil, fmt.Errorf("expected NAS type %#x, got %#x", want, m.Type)
		}
		return m, nil
	}
}

// Hold a valid acknowledgement briefly. A response in this interval proves
// that the gateway saw completion before the handset confirmed it.
func confirmAfterNAS(u *ueSim, result <-chan error, ack *nas.Message) error {
	select {
	case err := <-result:
		return fmt.Errorf("SGW completed before UE confirmation (result %v)", err)
	case <-time.After(200 * time.Millisecond):
	}
	if err := u.sendUL(ack, nas.SHTIntegrityCiphered); err != nil {
		return err
	}
	select {
	case err := <-result:
		return err
	case <-time.After(5 * time.Second):
		return fmt.Errorf("no SGW response after protected NAS confirmation")
	}
}

func runReactivation(ctx context.Context, mmeIP net.IP, port int, plmn ident.PLMN, prefix string, sgw *sgwStub, log *slog.Logger) error {
	enb, err := dialENB(mmeIP, port, "reactivation", 0x1001, plmn, 1, net.ParseIP("127.0.1.1"), log)
	if err != nil {
		return err
	}
	defer enb.close()
	u := newUE(imsiN(prefix, 1), key(testK), key(testOPc))
	if err := u.attach(enb, "internet"); err != nil {
		return fmt.Errorf("attach: %w", err)
	}
	ims, err := u.pdnConnect("ims")
	if err != nil {
		return err
	}
	if err := u.release(); err != nil {
		return err
	}
	release := func(ebi uint8) <-chan error {
		result := make(chan error, 1)
		go func() { result <- sgw.releaseLinked(ctx, u.imsi, ebi) }()
		return result
	}
	secondary := release(ims)
	var paged *enbSim
	select {
	case paged = <-u.paged:
	case err := <-secondary:
		return fmt.Errorf("SGW completed the idle IMS release before paging or UE confirmation: %v", err)
	case <-time.After(u.timeout):
		return fmt.Errorf("idle UE was not paged for IMS reactivation")
	}
	if err := u.serviceRequest(paged); err != nil {
		return err
	}
	d, err := u.protectedCommand(nas.DeactBearerReq)
	if err != nil {
		return err
	}
	cause, _ := d.U8(nas.FESMCause)
	if cause != nas.ESMReactivationRequested || d.EBI != ims || d.PTI != 0 {
		return fmt.Errorf("secondary PDN ESM command EBI=%d cause=%d PTI=%d", d.EBI, cause, d.PTI)
	}
	if err := confirmAfterNAS(u, secondary, nas.NewESM(nas.DeactBearerAcc, ims, 0)); err != nil {
		return err
	}
	p, err := u.expect(isMsg(s1ap.ProcERABRelease, s1ap.Initiating), "secondary E-RAB release")
	if err != nil {
		return err
	}
	removed, err := s1ap.DecERABList(p.Get(s1ap.IDERABToBeReleasedList), s1ap.KindWithCause)
	if err != nil || len(removed) != 1 || removed[0].ID != ims {
		return fmt.Errorf("unexpected E-RAB release %v", err)
	}
	if err := enb.send(s1ap.ERABReleaseResponse(u.mmeID, u.enbID, []uint8{ims}), 1); err != nil {
		return err
	}
	s := sgw.session(u.imsi)
	sgw.mu.Lock()
	internetUp := s != nil && len(s.pdns) == 1 && s.pdns[u.pdnEBI] == "internet" && s.bearers[u.pdnEBI] != nil && s.bearers[u.pdnEBI].enbTEID != 0
	sgw.mu.Unlock()
	if !internetUp {
		return fmt.Errorf("Internet bearer unavailable after secondary PDN release")
	}
	fmt.Printf("PASS idle IMS EBI %d paged and resumed, protected ESM cause 39 confirmed before GTP cause 16; Internet EBI %d retained\n", ims, u.pdnEBI)
	last := release(u.pdnEBI)
	d, err = u.protectedCommand(nas.DetachRequest)
	if err != nil {
		return err
	}
	typ, _ := d.U8(nas.FDetachType)
	if typ != 1 {
		return fmt.Errorf("last PDN detach type %d does not request reattach", typ)
	}
	if err := confirmAfterNAS(u, last, nas.NewEMM(nas.DetachAccept)); err != nil {
		return err
	}
	if err := u.awaitRelease(); err != nil {
		return err
	}
	if sgw.session(u.imsi) != nil {
		return fmt.Errorf("last PDN remained at SGW")
	}
	fresh := newUE(u.imsi, key(testK), key(testOPc))
	if err := fresh.attach(enb, "internet"); err != nil {
		return fmt.Errorf("fresh attach following reattach-required detach: %w", err)
	}
	if err := fresh.detach(); err != nil {
		return fmt.Errorf("cleanup detach: %w", err)
	}
	fmt.Println("PASS last PDN received integrity-protected reattach-required detach, protected UE accept before GTP cause 16, radio released; fresh Internet attach succeeded")
	return nil
}
