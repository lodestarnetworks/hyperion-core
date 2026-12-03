package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"

	"lodestarnetworks.co.uk/mme/internal/nas"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
	"lodestarnetworks.co.uk/mme/internal/sec"
)

// ciotOpts selects cellular IoT behaviour for a simulated UE.
type ciotOpts struct {
	cp    bool   // control plane CIoT optimisation (data over NAS)
	up    bool   // user plane CIoT optimisation (suspend and resume)
	nonIP bool   // request a non-IP PDN connection
	noPDN bool   // attach without PDN connection
	t3324 []byte // requested active timer (PSM)
	t3412 []byte // requested extended periodic TAU timer
	edrx  []byte // requested eDRX parameters
}

// request adds the CIoT IEs to an ATTACH or TAU REQUEST.
func (o ciotOpts) request(m *nas.Message) {
	if o.cp {
		m.SetU8(nas.FAdditionalUpdType, 0x02) // preferred CIoT network behaviour: control plane
	}
	if o.up {
		m.SetU8(nas.FAdditionalUpdType, 0x04) // preferred CIoT network behaviour: user plane
	}
	if o.t3324 != nil {
		m.Set(nas.FT3324, o.t3324)
	}
	if o.t3412 != nil {
		m.Set(nas.FT3412Ext, o.t3412)
	}
	if o.edrx != nil {
		m.Set(nas.FEDRX, o.edrx)
	}
}

// ueNetCapCIoT adds control plane CIoT and EMM-REGISTERED without PDN
// connectivity to the basic capabilities.
var ueNetCapCIoT = []byte{0xf0, 0xf0, 0xc0, 0x40, 0x00, 0x24, 0x00}

// ueNetCapUPCIoT adds user plane CIoT and S1-U data.
var ueNetCapUPCIoT = []byte{0xf0, 0xf0, 0xc0, 0x40, 0x00, 0x18, 0x00}

// finishCIoTAttach completes an attach that uses no radio bearers: ATTACH
// ACCEPT arrives in a downlink NAS transport.
func (u *ueSim) finishCIoTAttach(e *enbSim) error {
	acc, err := u.expectNAS(nas.AttachAccept)
	if err != nil {
		return err
	}
	u.lastAccept = acc
	gid, err := nas.DecodeEPSMobileID(acc.Get(nas.FGUTI))
	if err != nil {
		return fmt.Errorf("GUTI: %w", err)
	}
	u.guti = gid.GUTI
	inner, err := nas.Decode(acc.Get(nas.FESMContainer), true)
	if err != nil {
		return fmt.Errorf("ESM container: %w", err)
	}
	var reply *nas.Message
	switch {
	case u.ciot.noPDN:
		if inner.Type != nas.ESMDummyMessage {
			return fmt.Errorf("attach without PDN answered with %s", inner.Name())
		}
		reply = nas.NewESM(nas.ESMDummyMessage, 0, 0)
	default:
		if inner.Type != nas.ActDefaultBearerReq {
			return fmt.Errorf("expected default bearer activation, got %s", inner.Name())
		}
		if c, _ := inner.U8(nas.FCPOnly); c != 1 {
			return fmt.Errorf("default bearer is not control plane only")
		}
		_, u.ip, _ = nas.DecodePDNAddress(inner.Get(nas.FPDNAddress))
		u.pdnEBI = inner.EBI
		reply = nas.NewESM(nas.ActDefaultBearerAcc, inner.EBI, inner.PTI)
	}
	if err := u.sendUL(nas.NewEMM(nas.AttachComplete).Set(nas.FESMContainer, reply.MustEncode(false)), nas.SHTIntegrityCiphered); err != nil {
		return err
	}
	e.mu.Lock()
	e.paging[u.guti.MTMSI] = u
	e.mu.Unlock()
	return nil
}

// cpData sends uplink data in an ESM DATA TRANSPORT and expects the
// application's echo back the same way.
func (u *ueSim) cpData(payload string) error {
	m := nas.NewESM(nas.ESMDataTransport, u.pdnEBI, 0).Set(nas.FUserData, udpPacket(u.ip, appServer, 40000, 7, []byte(payload)))
	if err := u.sendUL(m, nas.SHTIntegrityCiphered); err != nil {
		return err
	}
	return u.expectEcho(payload)
}

func (u *ueSim) expectEcho(payload string) error {
	dl, err := u.expectNAS(nas.ESMDataTransport)
	if err != nil {
		return err
	}
	_, _, _, _, got, ok := udpPayload(dl.Get(nas.FUserData))
	if !ok || string(got) != "echo:"+payload {
		return fmt.Errorf("downlink data %q, want %q", got, "echo:"+payload)
	}
	return nil
}

// cpServiceRequest sends uplink data from idle in a CONTROL PLANE SERVICE
// REQUEST (the ESM container ciphered on its own with the message count).
func (u *ueSim) cpServiceRequest(e *enbSim, payload string) error {
	u.connect(e)
	req := nas.NewEMM(nas.CPServiceRequest).SetU8(nas.FCPServiceType, 1).SetU8(nas.FNASKSI, u.sec.KSI)
	if payload != "" {
		esm := nas.NewESM(nas.ESMDataTransport, u.pdnEBI, 0).Set(nas.FUserData, udpPacket(u.ip, appServer, 40000, 7, []byte(payload))).MustEncode(false)
		c := esm
		if u.sec.EncAlg != 0 {
			var err error
			if c, err = sec.Cipher(u.sec.EncAlg, u.sec.KNASEnc, u.sec.ULCount, 0, sec.Uplink, esm); err != nil {
				return err
			}
		}
		req.SetU8(nas.FCPServiceType, 0).Set(nas.FESMContainer, c)
	}
	pdu, err := u.sec.Seal(req.MustEncode(false), nas.SHTIntegrity, sec.Uplink)
	if err != nil {
		return err
	}
	st := &s1ap.STMSI{MMEC: u.guti.MMEC, MTMSI: u.guti.MTMSI}
	if err := e.send(s1ap.InitialUEMessage(u.enbID, pdu, e.tai, e.ecgi, s1ap.RRCMOData, st, nil), 1); err != nil {
		return err
	}
	if _, err := u.expectNAS(nas.ServiceAccept); err != nil {
		return err
	}
	if payload == "" {
		payload = "wake"
	}
	return u.expectEcho(payload)
}

// runCIoT exercises cellular IoT: power saving mode, eDRX, attach without
// PDN connection and data over NAS (S11-U) from connected and idle.
func runCIoT(s *stepper, enb *enbSim, prefix string, sgw *sgwStub) {
	u := newUE(imsiN(prefix, 60), key(testK), key(testOPc))
	u.netCap = ueNetCapCIoT
	u.ciot = ciotOpts{cp: true, t3324: []byte{0x05}, t3412: []byte{0x21}, edrx: []byte{0x13}}
	if !s.step("CIoT attach: data over NAS, PSM and eDRX negotiated", func() error {
		if err := u.attach(enb, "internet"); err != nil {
			return err
		}
		a := u.lastAccept
		if a.Get(nas.FT3324) == nil || a.Get(nas.FT3412Ext) == nil || a.Get(nas.FEDRX) == nil {
			return fmt.Errorf("accept lacks PSM/eDRX timers")
		}
		if f := a.Get(nas.FEPSNetFeatSupport); len(f) == 0 || f[0]&0x80 == 0 {
			return fmt.Errorf("network does not advertise control plane CIoT")
		}
		return nil
	}) {
		return
	}
	s.step("Control plane data: ESM DATA TRANSPORT <-> S11-U", func() error {
		return u.cpData("temperature=21.5")
	})
	s.step("CONTROL PLANE SERVICE REQUEST from idle with data", func() error {
		if err := u.release(); err != nil {
			return err
		}
		if err := u.cpServiceRequest(enb, "door=open"); err != nil {
			return err
		}
		return u.release()
	})
	s.step("Paging carries the UE's eDRX cycle", func() error {
		if err := u.awaitPagingAfter(func() error { return sgwEchoDL(sgw, u) }); err != nil {
			return err
		}
		p := enb.lastPaging.Load()
		if p == nil || p.Get(s1ap.IDPagingEDRXInformation) == nil {
			return fmt.Errorf("paging without Paging-eDRX information")
		}
		return u.cpServiceRequest(enb, "")
	})
	s.step("CIoT detach", func() error { return u.detach() })

	n := newUE(imsiN(prefix, 61), key(testK), key(testOPc))
	n.netCap = ueNetCapCIoT
	n.ciot = ciotOpts{noPDN: true}
	s.step("Attach without PDN connection (ESM DUMMY MESSAGE)", func() error {
		csr := sgw.stats.csr.Load()
		if err := n.attach(enb, ""); err != nil {
			return err
		}
		if sgw.stats.csr.Load() != csr {
			return fmt.Errorf("a session was created for a UE registered without PDN")
		}
		return n.detach()
	})

	p := newUE(imsiN(prefix, 62), key(testK), key(testOPc))
	p.ciot = ciotOpts{t3324: []byte{0x01}}
	s.step("Power saving mode: downlink data rejected once the active timer expires", func() error {
		if err := p.attach(enb, "internet"); err != nil {
			return err
		}
		if err := p.release(); err != nil {
			return err
		}
		time.Sleep(2500 * time.Millisecond)
		err := sgw.downlinkData(context.Background(), p.imsi)
		if err == nil || !strings.Contains(err.Error(), "cause 90") {
			return fmt.Errorf("want DDN rejected with cause 90 (unable to page), got %v", err)
		}
		return nil
	})
}

// awaitPagingAfter triggers downlink data and waits for the UE to be paged.
func (u *ueSim) awaitPagingAfter(trigger func() error) error {
	if err := trigger(); err != nil {
		return err
	}
	_, err := u.awaitPaging()
	return err
}

// sgwEchoDL makes the SGW stub send downlink data over S11-U.
func sgwEchoDL(sgw *sgwStub, u *ueSim) error {
	sgw.mu.Lock()
	defer sgw.mu.Unlock()
	for _, b := range sgw.cp {
		if sess := sgw.byIMSI[u.imsi]; sess != nil && sess.bearers[b.ebi] == b {
			return sgw.gtpu.Send(&net.UDPAddr{IP: b.mmeS11U.IP(), Port: 2152}, b.mmeS11U.TEID,
				udpPacket(appServer, u.ip, 7, 40000, []byte("echo:wake")))
		}
	}
	return fmt.Errorf("no S11-U bearer for %s", u.imsi)
}

// udpPacket builds an IPv4/UDP datagram, as a CIoT device would send.
func udpPacket(src, dst net.IP, sport, dport uint16, payload []byte) []byte {
	b := make([]byte, 28, 28+len(payload))
	b[0], b[8], b[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(b[2:], uint16(28+len(payload)))
	copy(b[12:16], src.To4())
	copy(b[16:20], dst.To4())
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(b[10:], ^uint16(sum))
	binary.BigEndian.PutUint16(b[20:], sport)
	binary.BigEndian.PutUint16(b[22:], dport)
	binary.BigEndian.PutUint16(b[24:], uint16(8+len(payload)))
	return append(b, payload...)
}

// udpPayload returns the payload and endpoints of an IPv4/UDP datagram.
func udpPayload(b []byte) (src, dst net.IP, sport, dport uint16, payload []byte, ok bool) {
	if len(b) < 28 || b[0]>>4 != 4 || b[9] != 17 {
		return nil, nil, 0, 0, nil, false
	}
	ihl := int(b[0]&0x0f) * 4
	if len(b) < ihl+8 {
		return nil, nil, 0, 0, nil, false
	}
	return net.IP(b[12:16]), net.IP(b[16:20]), binary.BigEndian.Uint16(b[ihl:]), binary.BigEndian.Uint16(b[ihl+2:]), b[ihl+8:], true
}

var appServer = net.IPv4(10, 45, 0, 1)
