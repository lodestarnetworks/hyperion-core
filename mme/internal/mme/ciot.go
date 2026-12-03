package mme

// Cellular IoT (TS 23.401 4.3.17, 4.3.22, 5.3.4B): power saving mode,
// extended idle-mode DRX, EMM-REGISTERED without PDN connection and the
// control plane CIoT EPS optimisation, where small data travels in NAS
// (ESM DATA TRANSPORT) between the UE and the MME and over S11-U (GTP-U)
// between the MME and the SGW.

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"lodestarnetworks.co.uk/mme/internal/gtpu"
	"lodestarnetworks.co.uk/mme/internal/nas"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
	"lodestarnetworks.co.uk/mme/internal/sec"
)

// GTPv2 F-TEID interface types for S11-U.
const (
	ifS11UMME = 38
	ifS11USGW = 39
)

const maxBufferedDL = 16

type evCPData struct{ payload []byte }

// decodeTimer3 decodes a GPRS timer 3 value (TS 24.008 10.5.7.4a).
func decodeTimer3(b byte) time.Duration {
	v := time.Duration(b & 0x1f)
	switch b >> 5 {
	case 0:
		return v * 10 * time.Minute
	case 1:
		return v * time.Hour
	case 2:
		return v * 10 * time.Hour
	case 3:
		return v * 2 * time.Second
	case 4:
		return v * 30 * time.Second
	case 5:
		return v * time.Minute
	case 6:
		return v * 320 * time.Hour
	}
	return 0
}

// negotiatePowerSaving accepts PSM and eDRX requested in an ATTACH or TAU
// REQUEST (capped by configuration) and adds them to the accept.
func (u *UE) negotiatePowerSaving(req, acc *nas.Message) {
	c := u.m.cfg.CIoT
	u.t3324, u.t3412ext, u.edrx = nil, nil, nil
	if c.PSM {
		if b := req.Get(nas.FT3324); len(b) == 1 && b[0]>>5 != 7 {
			v := b[0]
			if max := time.Duration(c.MaxActiveTimeSec) * time.Second; max > 0 && nas.DecodeGPRSTimer(v) > max {
				v = nas.GPRSTimer(max)
			}
			u.t3324 = []byte{v}
			acc.Set(nas.FT3324, u.t3324)
		}
		if b := req.Get(nas.FT3412Ext); len(b) == 1 && b[0]>>5 != 7 {
			v := b[0]
			if max := time.Duration(c.MaxPeriodicTAUMin) * time.Minute; max > 0 && decodeTimer3(v) > max {
				v = nas.GPRSTimer3(max)
			}
			u.t3412ext = []byte{v}
			acc.Set(nas.FT3412Ext, u.t3412ext)
		}
	}
	if c.EDRX {
		if b := req.Get(nas.FEDRX); len(b) >= 1 {
			u.edrx = append([]byte(nil), b[:1]...)
			acc.Set(nas.FEDRX, u.edrx)
		}
	}
}

// periodicTAU is the negotiated periodic tracking area update timer.
func (u *UE) periodicTAU() time.Duration {
	if len(u.t3412ext) == 1 {
		if d := decodeTimer3(u.t3412ext[0]); d > 0 {
			return d
		}
	}
	return time.Duration(u.m.cfg.NAS.T3412Min) * time.Minute
}

// inPSM reports whether an idle UE's active timer has run out: it is in
// power saving mode and cannot be paged until it next contacts the network.
func (u *UE) inPSM() bool {
	if u.ecm != ecmIdle || len(u.t3324) != 1 || u.idleSince.IsZero() {
		return false
	}
	return time.Since(u.idleSince) > nas.DecodeGPRSTimer(u.t3324[0])
}

// pagingEDRX returns the S1AP Paging eDRX Information for the UE, if any.
func (u *UE) pagingEDRX() []byte {
	if len(u.edrx) != 1 {
		return nil
	}
	return s1ap.EncPagingEDRX(min(u.edrx[0]&0x0f, 13), u.edrx[0]>>4)
}

// ---- control plane CIoT optimisation ----

// wantsCPCIoT decides whether the UE uses data over NAS: it must support
// the control plane optimisation and prefer it (or lack S1-U data support).
func (u *UE) wantsCPCIoT(req *nas.Message) bool {
	if !u.m.cfg.CIoT.ControlPlane || !u.capBit(5, 0x04) {
		return false
	}
	aut, _ := req.U8(nas.FAdditionalUpdType)
	return aut>>1&3 == 1 || !u.capBit(5, 0x10)
}

// attachWithoutPDN reports whether an ATTACH REQUEST asks to register
// without a PDN connection (ESM DUMMY MESSAGE) and that is allowed.
func (u *UE) attachWithoutPDN(esm *nas.Message) bool {
	return esm.Type == nas.ESMDummyMessage && u.m.cfg.CIoT.AttachWithoutPDN && u.capBit(5, 0x20)
}

// startGTPU opens the S11-U endpoint.
func (m *MME) startGTPU() error {
	if !m.cfg.CIoT.ControlPlane {
		return nil
	}
	c, err := gtpu.Listen(net.JoinHostPort(m.res.S11IP.String(), strconv.Itoa(gtpu.Port)), m.onS11U, m.log)
	if err != nil {
		return fmt.Errorf("S11-U listen: %w", err)
	}
	m.gtpu = c
	go c.Serve(m.ctx)
	return nil
}

// onS11U delivers downlink data from the SGW to the UE's actor.
func (m *MME) onS11U(teid uint32, payload []byte, _ *net.UDPAddr) {
	if u := m.ues.byCPTEID(teid); u != nil {
		u.post(&evCPData{payload: payload})
	}
}

// cpTEID returns (allocating on first use) the UE's S11-U TEID.
func (u *UE) cpTEID() uint32 {
	if u.s11u == 0 {
		u.s11u = u.m.allocTEID()
		u.m.ues.setCPTEID(u, u.s11u)
	}
	return u.s11u
}

func (u *UE) cpBearer() *Bearer {
	for _, p := range u.pdns {
		if b := p.Bearers[p.EBI]; b != nil && b.S11U != nil {
			return b
		}
	}
	return nil
}

// cpUplink relays uplink user data from an ESM DATA TRANSPORT to the SGW.
func (u *UE) cpUplink(msg *nas.Message) {
	data := msg.Get(nas.FUserData)
	if p := u.scefPDN(msg.EBI); p != nil && len(data) > 0 {
		u.niddUplink(p, data)
		if rai, _ := msg.U8(nas.FReleaseAssist); rai&3 == 1 && u.s1 != nil && len(u.niddQueue) == 0 {
			u.holdAndRelease(causeNASNormal)
		}
		return
	}
	_, b := u.bearer(msg.EBI)
	if b == nil || b.S11U == nil || u.m.gtpu == nil || len(data) == 0 {
		u.m.log.Debug("control plane data dropped", "imsi", u.IMSI, "ebi", msg.EBI)
		return
	}
	u.m.gtpu.Send(&net.UDPAddr{IP: b.S11U.IP(), Port: gtpu.Port}, b.S11U.TEID, data)
	u.m.met.cpData.With("ul").Add(uint64(len(data)))
	if rai, _ := msg.U8(nas.FReleaseAssist); rai&3 == 1 && u.s1 != nil && len(u.dlBuffer) == 0 {
		// No further uplink or downlink data expected: release now.
		u.holdAndRelease(causeNASNormal)
	}
}

// onCPData delivers downlink data: in NAS when connected, else buffered
// while the UE is paged (dropped when it sleeps in PSM).
func (u *UE) onCPData(e *evCPData) {
	b := u.cpBearer()
	if b == nil {
		return
	}
	if u.s1 != nil {
		u.sendNAS(nas.NewESM(nas.ESMDataTransport, b.EBI, 0).Set(nas.FUserData, e.payload))
		u.m.met.cpData.With("dl").Add(uint64(len(e.payload)))
		return
	}
	if u.inPSM() || u.emm != emmRegistered {
		u.m.met.causes.With("cp-data", "ue-in-psm").Inc()
		return
	}
	if len(u.dlBuffer) < maxBufferedDL {
		u.dlBuffer = append(u.dlBuffer, e.payload)
	}
	if u.paging == nil {
		u.startPaging("downlink data (control plane)", nil)
	}
}

// flushDL sends buffered downlink data after the UE connected.
func (u *UE) flushDL() {
	b := u.cpBearer()
	for _, d := range u.dlBuffer {
		if b != nil {
			u.sendNAS(nas.NewESM(nas.ESMDataTransport, b.EBI, 0).Set(nas.FUserData, d))
			u.m.met.cpData.With("dl").Add(uint64(len(d)))
		}
	}
	u.dlBuffer = nil
}

// cpServiceRequest handles CONTROL PLANE SERVICE REQUEST (TS 24.301
// 5.6.1): an idle CIoT UE sends uplink data or answers paging without
// setting up radio bearers.
func (u *UE) cpServiceRequest(e *evNAS) {
	u.procedure = "cp-service-request"
	if u.IMSI == "" || u.sec == nil || !e.integrity || u.emm != emmRegistered {
		u.serviceReject(nas.EMMUEIdentityNotDerived, "unknown or unprotected control plane service request")
		return
	}
	u.onConnected()
	if c := e.msg.Get(nas.FESMContainer); len(c) > 0 {
		// The container value is ciphered on its own with the message's
		// NAS COUNT (TS 24.301 4.4.5).
		plain := c
		if u.sec.EncAlg != 0 {
			var err error
			if plain, err = sec.Cipher(u.sec.EncAlg, u.sec.KNASEnc, e.count, 0, sec.Uplink, c); err != nil {
				plain = nil
			}
		}
		if esm, err := nas.Decode(plain, false); err == nil && esm.Type == nas.ESMDataTransport {
			u.cpUplink(esm)
		}
	}
	var ebis []uint8
	for _, b := range u.allBearers() {
		ebis = append(ebis, b.EBI)
	}
	if u.s1 != nil {
		u.sendNAS(nas.NewEMM(nas.ServiceAccept).Set(nas.FEPSBearerCtxStatus, nas.EncodeBearerStatus(ebis)))
		u.flushDL()
		u.smsConnected()
		u.niddConnected()
	}
	u.m.met.procs.With("cp-service-request", "success").Inc()
}

// completeAttachCP finishes an attach that needs no radio bearers (data
// over NAS, or no PDN connection): ATTACH ACCEPT goes in a downlink NAS
// transport and no initial context setup is done.
func (u *UE) completeAttachCP(acc *nas.Message) error {
	t3450 := sec2(u.m.cfg.NAS.T3450Sec)
	for i := 0; i < 5; i++ {
		if err := u.sendNAS(acc); err != nil {
			return err
		}
		_, err := u.awaitNAS(t3450, nas.AttachComplete)
		if err == nil {
			return nil
		}
		if !errors.Is(err, errTimeout) {
			return err
		}
	}
	return errors.New("T3450 expired: no ATTACH COMPLETE")
}
