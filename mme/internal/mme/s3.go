package mme

// S3 (TS 23.401 5.3.3.3, 5.3.3.6, TS 23.272 6.3): interworking with 2G/3G
// S4-SGSNs, with this MME as the old node. A UE moving from E-UTRAN to
// GERAN/UTRAN presents a P-TMSI, routeing area and P-TMSI signature mapped
// from its GUTI (TS 23.003 2.8.2.2); the SGSN asks this MME for the context
// (Context Request or Identification Request) and receives the IMSI, a
// UMTS security context mapped from the EPS one (CK', IK', TS 33.401 A.13)
// and the PDN connections. The NAS token in the signature (TS 33.401 A.9)
// proves the request comes from the UE holding the EPS context. For CS
// fallback to GERAN without DTM the SGSN asks the MME to suspend the
// bearers at the SGW; they resume when the UE is back in E-UTRAN.

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/sec"
)

type evS3Suspend struct {
	peer *net.UDPAddr
	msg  *gtpv2.Message
}

// sgsnPeers turns configured S4-SGSNs into peers on the shared GTP-C socket.
func sgsnPeers(c config.S3) []*poolPeer {
	if !c.Enabled {
		return nil
	}
	var list []config.PoolPeer
	for _, s := range c.SGSNs {
		list = append(list, config.PoolPeer{Name: s.Name, Kind: "sgsn", Address: s.Address})
	}
	return newPoolPeers(list)
}

func (p *poolPeer) isSGSN() bool { return p != nil && strings.EqualFold(p.cfg.Kind, "sgsn") }

func (m *MME) isSGSN(a *net.UDPAddr) bool { return m.peerByAddr(a).isSGSN() }

// mappedIdentity reads the P-TMSI and P-TMSI signature an SGSN forwards.
func mappedIdentity(req *gtpv2.Message) (gtpv2.MappedIdentity, bool) {
	pt := req.Find(gtpv2.IEPTMSI, 0)
	if pt == nil || len(pt.Data) != 4 {
		return gtpv2.MappedIdentity{}, false
	}
	mi := gtpv2.MappedIdentity{PTMSI: binary.BigEndian.Uint32(pt.Data)}
	if s := req.Find(gtpv2.IEPTMSISignature, 0); s != nil && len(s.Data) == 3 {
		mi.Signature = uint32(s.Data[0])<<16 | uint32(s.Data[1])<<8 | uint32(s.Data[2])
	}
	return mi, true
}

// ueForSGSN finds the UE an SGSN asks about.
func (m *MME) ueForSGSN(req *gtpv2.Message) *UE {
	if mi, ok := mappedIdentity(req); ok {
		if u := m.ues.byMTMSI(mi.MTMSI()); u != nil {
			return u
		}
	}
	if imsi := decodeIMSI(req.Find(gtpv2.IEIMSI, 0)); imsi != "" {
		return m.ues.byIMSI(imsi)
	}
	return nil
}

// verifyNASToken checks the token in the P-TMSI signature against the
// UE's uplink NAS COUNT and returns the count it was made with.
func (u *UE) verifyNASToken(req *gtpv2.Message) (uint32, bool) {
	mi, ok := mappedIdentity(req)
	if !ok || u.sec == nil {
		return u.sec.ULCount, false
	}
	token := uint16(mi.Signature)
	for _, c := range []uint32{u.sec.ULCount, u.sec.ULCount + 1, u.sec.ULCount - 1} {
		if sec.NASToken(u.sec.KASME, c) == token {
			return c, true
		}
	}
	return 0, false
}

// umtsContext maps the EPS security context to a UMTS one for an SGSN.
func (u *UE) umtsContext(count uint32) *gtpv2.MMContextUMTS {
	ck, ik := sec.MapToUMTS(u.sec.KASME, count)
	c := &gtpv2.MMContextUMTS{KSI: u.sec.KSI, CK: ck, IK: ik, UENetCap: u.ueNetCap, MSNetCap: u.msNetCap}
	if len(u.drx) == 2 {
		c.DRX = u.drx
	}
	if u.IMEISV != "" {
		c.MEI = ident.EncodeTBCD(u.IMEISV)
	}
	if u.sub != nil {
		c.SubAMBRUL, c.SubAMBRDL = uint32(u.sub.AMBRUL/1000), uint32(u.sub.AMBRDL/1000)
	}
	dl, ul := u.ueAMBR()
	c.UsedAMBRUL, c.UsedAMBRDL = uint32(ul/1000), uint32(dl/1000)
	return c
}

// onS3Suspend handles SUSPEND NOTIFICATION from an SGSN: the UE went to
// GERAN for a CS call without dual transfer mode (TS 23.272 6.3).
func (m *MME) onS3Suspend(peer *net.UDPAddr, req *gtpv2.Message) *gtpv2.Message {
	u := m.ueForSGSN(req)
	if u == nil {
		return gtpv2.New(gtpv2.SuspendAcknowledge, 0, true, gtpv2.Cause(gtpv2.CauseContextNotFound))
	}
	u.post(&evS3Suspend{peer: peer, msg: req})
	return nil
}

func (u *UE) onS3SuspendNotification(e *evS3Suspend) {
	m := u.m
	cause := gtpv2.CauseAccepted
	if u.s11 == nil || u.emm != emmRegistered {
		cause = gtpv2.CauseContextNotFound
	} else {
		req := gtpv2.New(gtpv2.SuspendNotification, u.s11.remote, true, gtpv2.IMSI(u.IMSI))
		ctx, cancel := u.s11Context()
		rsp, err := m.s11Request(ctx, u.s11.sgw, req)
		cancel()
		switch {
		case err != nil:
			cause = gtpv2.CauseRemotePeerNotResponding
		case !gtpv2.Accepted(rsp.Find(gtpv2.IECause, 0).U8()):
			cause = rsp.Find(gtpv2.IECause, 0).U8()
		default:
			u.psSuspended = true
			m.event(u.IMSI, "suspend", "success", "CS fallback to GERAN without DTM ("+m.peerByAddr(e.peer).name()+")")
		}
	}
	m.replyS11(e.peer, e.msg, gtpv2.New(gtpv2.SuspendAcknowledge, 0, true, gtpv2.Cause(cause)))
}

// resumeBearers ends a suspension when the UE is back in E-UTRAN.
func (u *UE) resumeBearers() {
	if !u.psSuspended || u.s11 == nil {
		return
	}
	u.psSuspended = false
	req := gtpv2.New(gtpv2.ResumeNotification, u.s11.remote, true, gtpv2.IMSI(u.IMSI))
	ctx, cancel := u.s11Context()
	defer cancel()
	if _, err := u.m.s11Request(ctx, u.s11.sgw, req); err != nil {
		u.m.log.Warn("resume notification failed", "imsi", u.IMSI, "err", err)
		return
	}
	u.m.event(u.IMSI, "resume", "success", "bearers resumed after CS fallback")
}

// s3Label names an SGSN peer in events.
func s3Label(p *poolPeer) string { return fmt.Sprintf("S3 %s", p.name()) }
