package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/sec"
)

func decodeIMSIIE(ie *gtpv2.IE) string {
	if ie == nil {
		return ""
	}
	return ident.DecodeTBCD(ie.Data)
}

// sgsnStub is an S4-SGSN on S3: it asks the MME for UE contexts the way
// an SGSN does when a UE moves from E-UTRAN to GERAN/UTRAN.
type sgsnStub struct {
	conn *gtpv2.Conn
	ip   net.IP
	teid atomic.Uint32
}

func newSGSN(addr string, log *slog.Logger) (*sgsnStub, error) {
	s := &sgsnStub{}
	s.teid.Store(0x5000)
	c, err := gtpv2.Listen(addr, 1, func(*net.UDPAddr, *gtpv2.Message) *gtpv2.Message { return nil }, log)
	if err != nil {
		return nil, err
	}
	s.conn, s.ip = c, c.LocalAddr().IP
	go c.Serve(context.Background())
	return s, nil
}

// mapped returns the P-TMSI, P-TMSI signature (with the NAS token) and
// routeing area the UE derives from its GUTI (TS 23.003 2.8.2.2).
func (u *ueSim) mapped() gtpv2.MappedIdentity {
	token := sec.NASToken(u.sec.KASME, u.sec.ULCount)
	return gtpv2.MapGUTI(u.guti.MMEGI, u.guti.MMEC, u.guti.MTMSI, token)
}

func (s *sgsnStub) identityIEs(mi gtpv2.MappedIdentity) []*gtpv2.IE {
	p := make([]byte, 4)
	binary.BigEndian.PutUint32(p, mi.PTMSI)
	sig := []byte{byte(mi.Signature >> 16), byte(mi.Signature >> 8), byte(mi.Signature)}
	return []*gtpv2.IE{gtpv2.Raw(gtpv2.IEPTMSI, 0, p), gtpv2.Raw(gtpv2.IEPTMSISignature, 0, sig)}
}

// contextRequest performs Context Request / Response / Acknowledge.
func (s *sgsnStub) contextRequest(mme *net.UDPAddr, mi gtpv2.MappedIdentity) (*gtpv2.Message, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	req := gtpv2.New(gtpv2.ContextRequest, 0, true, s.identityIEs(mi)...)
	req.Add(gtpv2.FTEID{Interface: 14, TEID: s.teid.Add(1), IPv4: s.ip.To4()}.IE(0),
		gtpv2.U8IE(gtpv2.IERATType, 0, gtpv2.RATTypeUTRAN))
	rsp, err := s.conn.Request(ctx, mme, req)
	if err != nil {
		return nil, err
	}
	if c := rsp.Find(gtpv2.IECause, 0).U8(); !gtpv2.Accepted(c) {
		return rsp, fmt.Errorf("context response cause %d", c)
	}
	sender, err := gtpv2.ParseFTEID(rsp.Find(gtpv2.IEFTEID, 0))
	if err != nil {
		return rsp, errors.New("context response without the MME's S3 F-TEID")
	}
	s.conn.Acknowledge(mme, rsp, gtpv2.New(gtpv2.ContextAcknowledge, sender.TEID, true, gtpv2.Cause(gtpv2.CauseAccepted)))
	return rsp, nil
}

func (s *sgsnStub) request(mme *net.UDPAddr, m *gtpv2.Message) (*gtpv2.Message, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	return s.conn.Request(ctx, mme, m)
}

// runS3 exercises the MME towards an S4-SGSN.
func runS3(s *stepper, enb *enbSim, prefix string, mmeIP net.IP, sgsn *sgsnStub, sgw *sgwStub) {
	mme := &net.UDPAddr{IP: mmeIP, Port: 2123}
	u := newUE(imsiN(prefix, 97), key(testK), key(testOPc))
	if !s.step("S3: attach a UE that will move to UTRAN", func() error { return u.attach(enb, "internet") }) {
		return
	}
	s.step("S3: SGSN identification by mapped P-TMSI (NAS token checked) -> IMSI and UMTS keys", func() error {
		rsp, err := sgsn.request(mme, gtpv2.New(gtpv2.IdentificationRequest, 0, true, sgsn.identityIEs(u.mapped())...))
		if err != nil {
			return err
		}
		if c := rsp.Find(gtpv2.IECause, 0).U8(); !gtpv2.Accepted(c) {
			return fmt.Errorf("identification response cause %d", c)
		}
		_, ck, ik, ok := gtpv2.ParseMMContextUMTS(rsp.Find(gtpv2.IEMMContextUMTSQuad, 0))
		wantCK, wantIK := sec.MapToUMTS(u.sec.KASME, u.sec.ULCount)
		if !ok || !bytes.Equal(ck, wantCK) || !bytes.Equal(ik, wantIK) {
			return errors.New("CK'/IK' do not match the UE's mapped keys (TS 33.401 A.13)")
		}
		return nil
	})
	s.step("S3: forged NAS token -> user authentication failed", func() error {
		mi := u.mapped()
		mi.Signature ^= 0x5a5a
		rsp, err := sgsn.request(mme, gtpv2.New(gtpv2.IdentificationRequest, 0, true, sgsn.identityIEs(mi)...))
		if err != nil {
			return err
		}
		if c := rsp.Find(gtpv2.IECause, 0).U8(); c != gtpv2.CauseUserAuthFailed {
			return fmt.Errorf("cause %d, want user authentication failed", c)
		}
		return nil
	})
	s.step("S3: CS fallback to GERAN without DTM -> Suspend Notification relayed to the SGW", func() error {
		before := sgw.stats.suspend.Load()
		rsp, err := sgsn.request(mme, gtpv2.New(gtpv2.SuspendNotification, 0, true, sgsn.identityIEs(u.mapped())...))
		if err != nil {
			return err
		}
		if c := rsp.Find(gtpv2.IECause, 0).U8(); !gtpv2.Accepted(c) {
			return fmt.Errorf("suspend acknowledge cause %d", c)
		}
		if sgw.stats.suspend.Load() != before+1 {
			return errors.New("SGW saw no Suspend Notification")
		}
		return nil
	})
	s.step("S3: back in E-UTRAN -> bearers resumed at the SGW", func() error {
		before := sgw.stats.resume.Load()
		if err := u.release(); err != nil {
			return err
		}
		if err := u.serviceRequest(enb); err != nil {
			return err
		}
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if sgw.stats.resume.Load() == before+1 {
				return nil
			}
		}
		return errors.New("SGW saw no Resume Notification")
	})
	s.step("S3: routeing area update in UTRAN -> Context Request/Response/Ack, context handed over", func() error {
		if err := u.release(); err != nil {
			return err
		}
		rsp, err := sgsn.contextRequest(mme, u.mapped())
		if err != nil {
			return err
		}
		if rsp.Find(gtpv2.IEMMContextUMTSQuad, 0) == nil || rsp.Find(gtpv2.IEPDNConnection, 0) == nil {
			return errors.New("context response without UMTS MM context or PDN connection")
		}
		if decodeIMSIIE(rsp.Find(gtpv2.IEIMSI, 0)) != u.imsi {
			return errors.New("context response for another IMSI")
		}
		return nil
	})
}
