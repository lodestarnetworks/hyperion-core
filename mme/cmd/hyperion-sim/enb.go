package main

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/nas"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
	"lodestarnetworks.co.uk/mme/internal/sctp"
	"lodestarnetworks.co.uk/mme/internal/sec"
)

// enbSim is a simulated eNodeB with one S1-MME association.
type enbSim struct {
	name   string
	id     s1ap.GlobalENBID
	tai    ident.TAI
	ecgi   ident.ECGI
	ip     net.IP // user-plane address advertised to the SGW
	conn   *sctp.Conn
	log    *slog.Logger
	nextID atomic.Uint32
	teid   atomic.Uint32

	mu         sync.Mutex
	ues        map[uint32]*ueSim // by eNB-UE-S1AP-ID
	paging     map[uint32]*ueSim // by M-TMSI
	hoReq      chan *s1ap.PDU
	setup      chan *s1ap.PDU
	warnings   chan *s1ap.PDU // WRITE-REPLACE WARNING and KILL requests received
	lastPaging atomic.Pointer[s1ap.PDU]
	son        chan []byte // SON containers from MME CONFIGURATION TRANSFER
}

func dialENB(mme net.IP, port int, name string, enbID uint32, plmn ident.PLMN, tac uint16, upIP net.IP, log *slog.Logger) (*enbSim, error) {
	c, err := sctp.Dial(nil, mme, port, sctp.Config{OutStreams: 4, InStreams: 4}, 3*time.Second)
	if err != nil {
		return nil, err
	}
	e := &enbSim{name: name, id: s1ap.GlobalENBID{PLMN: plmn, Kind: 0, ID: enbID}, tai: ident.TAI{PLMN: plmn, TAC: tac},
		ecgi: ident.ECGI{PLMN: plmn, ECI: enbID<<8 | 1}, ip: upIP, conn: c, log: log, ues: map[uint32]*ueSim{},
		paging: map[uint32]*ueSim{}, hoReq: make(chan *s1ap.PDU, 4), setup: make(chan *s1ap.PDU, 1),
		warnings: make(chan *s1ap.PDU, 8), son: make(chan []byte, 4)}
	e.teid.Store(enbID << 12)
	go e.readLoop()
	req := s1ap.S1SetupRequest(e.id, name, []s1ap.SupportedTA{{TAC: tac, PLMNs: []ident.PLMN{plmn}}}, 2)
	if err := e.send(req, 0); err != nil {
		return nil, err
	}
	select {
	case rsp := <-e.setup:
		if rsp.Type != s1ap.Successful {
			c, _ := rsp.CauseIE()
			return nil, fmt.Errorf("S1 setup failed: %s", c)
		}
	case <-time.After(3 * time.Second):
		return nil, errors.New("no S1 SETUP RESPONSE")
	}
	return e, nil
}

func (e *enbSim) send(p *s1ap.PDU, stream uint16) error {
	_, err := e.conn.WriteMsg(p.Encode(), stream, sctp.PPIDS1AP)
	return err
}

func (e *enbSim) readLoop() {
	buf := make([]byte, 65536)
	for {
		n, _, err := e.conn.ReadMsg(buf)
		if err != nil {
			return
		}
		p, err := s1ap.Decode(append([]byte(nil), buf[:n]...))
		if err != nil {
			e.log.Error("sim eNB: undecodable PDU from MME", "err", err)
			continue
		}
		switch {
		case p.Code == s1ap.ProcS1Setup:
			e.setup <- p
		case p.Code == s1ap.ProcPaging:
			e.lastPaging.Store(p)
			s, _, _ := s1ap.DecUEPagingID(p.Get(s1ap.IDUEPagingID))
			if s != nil {
				e.mu.Lock()
				u := e.paging[s.MTMSI]
				e.mu.Unlock()
				if u != nil {
					select {
					case u.paged <- e:
					default:
					}
				}
			}
		case p.Code == s1ap.ProcHandoverResourceAllocation && p.Type == s1ap.Initiating:
			e.hoReq <- p
		case p.Code == s1ap.ProcWriteReplaceWarning && p.Type == s1ap.Initiating:
			id, _ := s1ap.DecBit16(p.Get(s1ap.IDMessageIdentifier))
			sn, _ := s1ap.DecBit16(p.Get(s1ap.IDSerialNumber))
			e.send(s1ap.WriteReplaceWarningResponse(id, sn), 0)
			select {
			case e.warnings <- p:
			default:
			}
		case p.Code == s1ap.ProcKill && p.Type == s1ap.Initiating:
			id, _ := s1ap.DecBit16(p.Get(s1ap.IDMessageIdentifier))
			sn, _ := s1ap.DecBit16(p.Get(s1ap.IDSerialNumber))
			e.send(s1ap.KillResponse(id, sn), 0)
			select {
			case e.warnings <- p:
			default:
			}
		case p.Code == s1ap.ProcMMEConfigurationTransfer:
			select {
			case e.son <- p.Get(s1ap.IDSONConfigurationTransferMCT):
			default:
			}
		case p.Code == s1ap.ProcMMEConfigurationUpdate, p.Code == s1ap.ProcOverloadStart, p.Code == s1ap.ProcOverloadStop:
		case p.Code == s1ap.ProcErrorIndication && !p.Has(s1ap.IDENBUES1APID):
			c, _ := p.CauseIE()
			e.log.Warn("sim eNB: error indication", "cause", c.String())
		default:
			var id uint32
			if v, ok := p.ENBUEID(); ok {
				id = v
			} else if b := p.Get(s1ap.IDUES1APIDs); b != nil {
				_, id, _, _ = s1ap.DecUES1APIDs(b)
			}
			e.mu.Lock()
			u := e.ues[id]
			e.mu.Unlock()
			if u != nil {
				u.rx <- rxPDU{enb: e, pdu: p}
			} else {
				e.log.Debug("sim eNB: PDU for unknown UE", "msg", p.Name(), "enb_ue_id", id)
			}
		}
	}
}

func (e *enbSim) attachUE(u *ueSim) uint32 {
	id := e.nextID.Add(1)
	e.mu.Lock()
	e.ues[id] = u
	e.mu.Unlock()
	return id
}

func (e *enbSim) detachUE(id uint32) {
	e.mu.Lock()
	delete(e.ues, id)
	e.mu.Unlock()
}

func (e *enbSim) close() { e.conn.Close() }

type rxPDU struct {
	enb *enbSim
	pdu *s1ap.PDU
}

// ueSim is a simulated UE with a MILENAGE USIM.
type ueSim struct {
	imsi    string
	imeisv  string
	mil     *sec.Milenage
	sqnMS   [6]byte
	sec     *nas.SecurityContext
	kasme   []byte
	guti    ident.GUTI
	enb     *enbSim
	enbID   uint32
	mmeID   uint32
	rx      chan rxPDU
	paged   chan *enbSim
	kenb    []byte
	ip      net.IP
	pdnEBI  uint8
	pti     uint8
	timeout time.Duration
	trace   func(string, ...any)
	netCap  []byte
	addSec  []byte    // UE additional security capability (5G algorithms)
	lastICS *s1ap.PDU // the last INITIAL CONTEXT SETUP REQUEST received

	ciot       ciotOpts     // CIoT behaviour for the next attach
	lastAccept *nas.Message // the last ATTACH ACCEPT

	attachResult uint8  // EPS attach result of the last ATTACH ACCEPT
	addUpdate    uint8  // additional update result of the last ATTACH ACCEPT (2: SMS only)
	emergency    bool   // attach for emergency bearer services
	lai          []byte // LAI from a combined attach
	tmsi         uint32 // CS TMSI from a combined attach
}

func newUE(imsi string, k, opc []byte) *ueSim {
	m, _ := sec.NewMilenage(k, opc)
	return &ueSim{imsi: imsi, imeisv: "35344901234567" + "01", mil: m, rx: make(chan rxPDU, 32), paged: make(chan *enbSim, 4),
		timeout: 8 * time.Second, trace: func(string, ...any) {}, netCap: ueNetCap}
}

// ueNetCap advertises EEA0-3 and EIA0-3.
var ueNetCap = []byte{0xf0, 0xf0, 0xc0, 0x40}

func (u *ueSim) expect(match func(*s1ap.PDU) bool, what string) (*s1ap.PDU, error) {
	deadline := time.After(u.timeout)
	for {
		select {
		case r := <-u.rx:
			if id, ok := r.pdu.MMEUEID(); ok && u.mmeID == 0 {
				u.mmeID = id
			}
			if match(r.pdu) {
				return r.pdu, nil
			}
			if r.pdu.Code == s1ap.ProcDownlinkNASTransport {
				if m, err := u.openDL(r.pdu.NASPDU()); err == nil && m.Type == nas.EMMInformation {
					continue
				}
			}
			u.trace("ignoring", "msg", r.pdu.Name(), "waiting_for", what)
		case <-deadline:
			return nil, fmt.Errorf("timeout waiting for %s", what)
		}
	}
}

func isMsg(code uint8, t s1ap.PDUType) func(*s1ap.PDU) bool {
	return func(p *s1ap.PDU) bool { return p.Code == code && p.Type == t }
}

// openDL verifies and deciphers a downlink NAS PDU.
func (u *ueSim) openDL(pdu []byte) (*nas.Message, error) {
	sht := nas.SecurityHeaderType(pdu)
	if sht == nas.SHTPlain || pdu[0]&0x0f == nas.PDESM {
		return nas.Decode(pdu, true)
	}
	if u.sec == nil {
		return nil, errors.New("protected NAS without security context")
	}
	plain, _, _, err := u.sec.Open(pdu, sec.Downlink)
	if err != nil {
		return nil, err
	}
	return nas.Decode(plain, true)
}

func (u *ueSim) expectNAS(typ uint8) (*nas.Message, error) {
	for {
		p, err := u.expect(isMsg(s1ap.ProcDownlinkNASTransport, s1ap.Initiating), nas.MsgName(0, typ))
		if err != nil {
			return nil, err
		}
		m, err := u.openDL(p.NASPDU())
		if err != nil {
			return nil, fmt.Errorf("downlink NAS: %w", err)
		}
		if m.Type == nas.EMMInformation && typ != nas.EMMInformation {
			continue
		}
		if m.Type != typ {
			if m.Type == nas.AttachReject || m.Type == nas.TAUReject || m.Type == nas.ServiceReject {
				c, _ := m.U8(nas.FEMMCause)
				return m, &rejectError{msg: m.Name(), cause: c}
			}
			return m, fmt.Errorf("expected %s, got %s", nas.MsgName(0, typ), m.Name())
		}
		return m, nil
	}
}

// rejectError reports an EMM reject received instead of the expected message.
type rejectError struct {
	msg   string
	cause uint8
}

func (e *rejectError) Error() string { return fmt.Sprintf("%s with EMM cause #%d", e.msg, e.cause) }

func (u *ueSim) sendUL(m *nas.Message, sht uint8) error {
	plain := m.MustEncode(false)
	pdu := plain
	if sht != nas.SHTPlain {
		var err error
		if pdu, err = u.sec.Seal(plain, sht, sec.Uplink); err != nil {
			return err
		}
	}
	return u.enb.send(s1ap.UplinkNASTransport(u.mmeID, u.enbID, pdu, u.enb.tai, u.enb.ecgi), 1)
}

func (u *ueSim) connect(e *enbSim) {
	u.enb = e
	u.enbID = e.attachUE(u)
	u.mmeID = 0
}

// attach performs a full EPS attach with authentication, security mode,
// ESM information, initial context setup and attach complete.
func (u *ueSim) attach(e *enbSim, apn string) error { return u.attachWith(e, apn, false) }

// attachGUTI attaches with the current GUTI in an integrity-protected
// ATTACH REQUEST, as a UE does after moving to another MME's area.
func (u *ueSim) attachGUTI(e *enbSim, apn string) error { return u.attachWith(e, apn, true) }

func (u *ueSim) attachWith(e *enbSim, apn string, withGUTI bool) error {
	u.connect(e)
	u.pti = 1
	esmInfo := uint8(1)
	if u.ciot.cp || u.ciot.noPDN {
		esmInfo = 0
	}
	pdnType := nas.PDNIPv4
	if u.ciot.nonIP {
		pdnType = nas.PDNNonIP
	}
	reqType, attachType := uint8(1), uint8(2)
	if u.emergency {
		reqType, attachType, esmInfo = 4, 6, 0 // emergency PDN connection, EPS emergency attach
	}
	esm := nas.NewESM(nas.PDNConnectivityReq, 0, u.pti).SetU8(nas.FRequestType, reqType).SetU8(nas.FPDNType, pdnType).SetU8(nas.FESMInfoFlag, esmInfo)
	if u.ciot.noPDN {
		esm = nas.NewESM(nas.ESMDummyMessage, 0, 0)
	}
	att := nas.NewEMM(nas.AttachRequest).SetU8(nas.FAttachType, attachType).SetU8(nas.FNASKSI, 7).
		Set(nas.FEPSMobileID, nas.EncodeEPSMobileIDIMSI(u.imsi)).Set(nas.FUENetCap, u.netCap).
		Set(nas.FESMContainer, esm.MustEncode(false)).Set(nas.FDRX, []byte{0x00, 0x70}).
		Set(nas.FMSNetCap, []byte{0xe5, 0xe0, 0x34}).Set(nas.FVoiceDomainPref, []byte{0x03})
	if u.addSec != nil {
		att.Set(nas.FUEAddSecCap, u.addSec)
	}
	u.ciot.request(att)
	pdu := att.MustEncode(false)
	var st *s1ap.STMSI
	if withGUTI && u.sec != nil {
		att.SetU8(nas.FNASKSI, u.sec.KSI).Set(nas.FEPSMobileID, nas.EncodeEPSMobileIDGUTI(u.guti))
		var err error
		if pdu, err = u.sec.Seal(att.MustEncode(false), nas.SHTIntegrity, sec.Uplink); err != nil {
			return err
		}
		st = &s1ap.STMSI{MMEC: u.guti.MMEC, MTMSI: u.guti.MTMSI}
	} else {
		u.sec = nil
	}
	if err := e.send(s1ap.InitialUEMessage(u.enbID, pdu, e.tai, e.ecgi, s1ap.RRCMOSignalling, st, nil), 1); err != nil {
		return err
	}
	// Authentication.
	m, err := u.expectNAS(nas.AuthRequest)
	if err != nil {
		return fmt.Errorf("authentication: %w", err)
	}
	rand, autn := m.Get(nas.FRAND), m.Get(nas.FAUTN)
	ksi, _ := m.U8(nas.FNASKSI)
	res, ck, ik, _, err := u.mil.UEAuthenticate(rand, autn, nil, u.sqnMS)
	if err != nil {
		return fmt.Errorf("USIM rejected AUTN: %w", err)
	}
	u.kasme = sec.KASME(ck[:], ik[:], e.tai.PLMN[:], autn[:6])
	// With a current security context (GUTI attach) the response is
	// protected with it, otherwise it is sent in clear (TS 24.301 4.4.4).
	sht := uint8(nas.SHTPlain)
	if u.sec != nil && u.sec.Active {
		sht = nas.SHTIntegrityCiphered
	}
	if err := u.sendUL(nas.NewEMM(nas.AuthResponse).Set(nas.FRES, res), sht); err != nil {
		return err
	}
	// Security mode command (integrity protected with the new context).
	p, err := u.expect(isMsg(s1ap.ProcDownlinkNASTransport, s1ap.Initiating), "SecurityModeCommand")
	if err != nil {
		return err
	}
	pdu = p.NASPDU()
	if nas.SecurityHeaderType(pdu) != nas.SHTIntegrityNew {
		return fmt.Errorf("SMC has security header type %d, want 3", nas.SecurityHeaderType(pdu))
	}
	smc, err := nas.Decode(nas.UnverifiedPlain(pdu), true)
	if err != nil || smc.Type != nas.SecurityModeCommand {
		return fmt.Errorf("expected SecurityModeCommand: %v", err)
	}
	algs, _ := smc.U8(nas.FSelectedAlgs)
	u.sec = &nas.SecurityContext{KSI: ksi, KASME: u.kasme, IntAlg: algs & 7, EncAlg: algs >> 4 & 7}
	u.sec.DeriveKeys()
	if _, _, _, err := u.sec.Open(pdu, sec.Downlink); err != nil {
		return fmt.Errorf("SMC MAC verification failed (MME and UE key derivation disagree): %w", err)
	}
	if rc := smc.Get(nas.FReplayedUESecCap); !bytes.Equal(rc[:2], u.netCap[:2]) {
		return fmt.Errorf("replayed UE security capabilities %x do not match %x", rc, u.netCap)
	}
	if rc := smc.Get(nas.FReplayedUEAddSec); !bytes.Equal(rc, u.addSec) {
		return fmt.Errorf("replayed UE additional security capability %x, sent %x", rc, u.addSec)
	}
	u.sec.Active = true
	if err := u.sendUL(nas.NewEMM(nas.SecurityModeComplete).Set(nas.FIMEISV, nas.EncodeMobileID(u.imeisv, nas.IDIMEISV)), nas.SHTIntegrityCipheredNew); err != nil {
		return err
	}
	smcCount := uint32(0)
	if u.ciot.cp || u.ciot.noPDN {
		return u.finishCIoTAttach(e)
	}
	// ESM information (none for an emergency attach: the PDN is the
	// operator's emergency APN).
	if !u.emergency {
		if _, err := u.expectNAS(nas.ESMInfoRequest); err != nil {
			return fmt.Errorf("ESM information: %w", err)
		}
		pco := &nas.PCO{}
		pco.Add(nas.PCODNSv4, nil)
		pco.Add(nas.PCOPCSCFv4, nil)
		pco.Add(nas.PCOIPAllocNAS, nil)
		info := nas.NewESM(nas.ESMInfoResponse, 0, u.pti).Set(nas.FAPN, nas.EncodeAPN(apn)).Set(nas.FPCO, pco.Encode())
		if err := u.sendUL(info, nas.SHTIntegrityCiphered); err != nil {
			return err
		}
	}
	// Initial context setup carrying ATTACH ACCEPT.
	ics, err := u.expect(isMsg(s1ap.ProcInitialContextSetup, s1ap.Initiating), "InitialContextSetupRequest")
	if err != nil {
		return err
	}
	u.lastICS = ics
	if err := u.checkKeNB(ics, smcCount); err != nil {
		return err
	}
	erabs, err := s1ap.DecERABList(ics.Get(s1ap.IDERABToBeSetupListCtxtSUReq), s1ap.KindSetupCtxtReq)
	if err != nil || len(erabs) != 1 || erabs[0].NAS == nil {
		return fmt.Errorf("ICS E-RAB list: %v", err)
	}
	acc, err := u.openDL(erabs[0].NAS)
	if err != nil || acc.Type != nas.AttachAccept {
		return fmt.Errorf("ATTACH ACCEPT in ICS: %v", err)
	}
	gid, err := nas.DecodeEPSMobileID(acc.Get(nas.FGUTI))
	if err != nil {
		return fmt.Errorf("GUTI: %w", err)
	}
	u.attachResult, _ = acc.U8(nas.FAttachResult)
	u.addUpdate, _ = acc.U8(nas.FAddUpdateResult)
	u.lai = acc.Get(nas.FLAI)
	if mi := acc.Get(nas.FMSIdentity); mi != nil {
		if id, err := nas.DecodeMobileID(mi); err == nil {
			u.tmsi = id.TMSI
		}
	}
	u.guti = gid.GUTI
	act, err := nas.Decode(acc.Get(nas.FESMContainer), true)
	if err != nil || act.Type != nas.ActDefaultBearerReq {
		return fmt.Errorf("activate default bearer: %v", err)
	}
	_, u.ip, _ = nas.DecodePDNAddress(act.Get(nas.FPDNAddress))
	u.pdnEBI = act.EBI
	if err := u.icsResponse(erabs); err != nil {
		return err
	}
	acceptBearer := nas.NewESM(nas.ActDefaultBearerAcc, act.EBI, act.PTI)
	if err := u.sendUL(nas.NewEMM(nas.AttachComplete).Set(nas.FESMContainer, acceptBearer.MustEncode(false)), nas.SHTIntegrityCiphered); err != nil {
		return err
	}
	e.mu.Lock()
	e.paging[u.guti.MTMSI] = u
	e.mu.Unlock()
	return nil
}

func (u *ueSim) checkKeNB(ics *s1ap.PDU, ulCount uint32) error {
	k, err := s1ap.DecSecurityKey(ics.Get(s1ap.IDSecurityKey))
	if err != nil {
		return err
	}
	want := sec.KeNB(u.kasme, ulCount)
	if !bytes.Equal(k, want) {
		return fmt.Errorf("K_eNB mismatch: MME sent %x, UE derived %x (UL count %d)", k[:8], want[:8], ulCount)
	}
	u.kenb = k
	return nil
}

func (u *ueSim) icsResponse(erabs []s1ap.ERAB) error {
	var ok []s1ap.ERAB
	for _, r := range erabs {
		ok = append(ok, s1ap.ERAB{ID: r.ID, Addr: ident.IPBytes(u.enb.ip), TEID: u.enb.teid.Add(1)})
	}
	return u.enb.send(s1ap.InitialContextSetupResponse(u.mmeID, u.enbID, ok, nil), 1)
}

// release simulates RRC inactivity: the eNB requests an S1 release.
func (u *ueSim) release() error {
	if err := u.enb.send(s1ap.UEContextReleaseRequest(u.mmeID, u.enbID,
		s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNUserInactivity}), 1); err != nil {
		return err
	}
	return u.awaitRelease()
}

func (u *ueSim) awaitRelease() error {
	p, err := u.expect(isMsg(s1ap.ProcUEContextRelease, s1ap.Initiating), "UEContextReleaseCommand")
	if err != nil {
		return err
	}
	_ = p
	err = u.enb.send(s1ap.UEContextReleaseComplete(u.mmeID, u.enbID), 1)
	u.enb.detachUE(u.enbID)
	u.mmeID = 0
	return err
}

// serviceRequest re-establishes the user plane from ECM-IDLE.
func (u *ueSim) serviceRequest(e *enbSim) error {
	u.connect(e)
	count := u.sec.ULCount
	sr, err := u.sec.BuildServiceRequest()
	if err != nil {
		return err
	}
	st := &s1ap.STMSI{MMEC: u.guti.MMEC, MTMSI: u.guti.MTMSI}
	if err := e.send(s1ap.InitialUEMessage(u.enbID, sr, e.tai, e.ecgi, s1ap.RRCMOData, st, nil), 1); err != nil {
		return err
	}
	ics, err := u.expect(isMsg(s1ap.ProcInitialContextSetup, s1ap.Initiating), "InitialContextSetupRequest")
	if err != nil {
		return err
	}
	if err := u.checkKeNB(ics, count); err != nil {
		return err
	}
	erabs, err := s1ap.DecERABList(ics.Get(s1ap.IDERABToBeSetupListCtxtSUReq), s1ap.KindSetupCtxtReq)
	if err != nil || len(erabs) == 0 {
		return fmt.Errorf("ICS E-RAB list: %v", err)
	}
	return u.icsResponse(erabs)
}

// tau performs an idle-mode periodic tracking area update.
func (u *ueSim) tau(e *enbSim) error {
	u.connect(e)
	req := nas.NewEMM(nas.TAURequest).SetU8(nas.FUpdateType, 3).SetU8(nas.FNASKSI, u.sec.KSI).
		Set(nas.FOldGUTI, nas.EncodeEPSMobileIDGUTI(u.guti)).Set(nas.FUENetCap, u.netCap)
	pdu, err := u.sec.Seal(req.MustEncode(false), nas.SHTIntegrity, sec.Uplink)
	if err != nil {
		return err
	}
	st := &s1ap.STMSI{MMEC: u.guti.MMEC, MTMSI: u.guti.MTMSI}
	if err := e.send(s1ap.InitialUEMessage(u.enbID, pdu, e.tai, e.ecgi, s1ap.RRCMOSignalling, st, nil), 1); err != nil {
		return err
	}
	acc, err := u.expectNAS(nas.TAUAccept)
	if err != nil {
		return err
	}
	if g := acc.Get(nas.FGUTI); g != nil {
		id, _ := nas.DecodeEPSMobileID(g)
		e.mu.Lock()
		delete(e.paging, u.guti.MTMSI)
		u.guti = id.GUTI
		e.paging[u.guti.MTMSI] = u
		e.mu.Unlock()
		if err := u.sendUL(nas.NewEMM(nas.TAUComplete), nas.SHTIntegrityCiphered); err != nil {
			return err
		}
	}
	return u.awaitRelease()
}

// detach performs a UE-initiated EPS detach (not switch-off).
func (u *ueSim) detach() error {
	req := nas.NewEMM(nas.DetachRequest).SetU8(nas.FDetachType, 1).SetU8(nas.FNASKSI, u.sec.KSI).
		Set(nas.FEPSMobileID, nas.EncodeEPSMobileIDGUTI(u.guti))
	if err := u.sendUL(req, nas.SHTIntegrityCiphered); err != nil {
		return err
	}
	if _, err := u.expectNAS(nas.DetachAccept); err != nil {
		return err
	}
	return u.awaitRelease()
}

// pdnConnect requests an additional PDN connection (e.g. the IMS APN).
func (u *ueSim) pdnConnect(apn string) (uint8, error) {
	act, err := u.pdnConnectFamily(apn, nas.PDNIPv4, nil)
	if err != nil {
		return 0, err
	}
	return act.EBI, nil
}

func (u *ueSim) pdnConnectFamily(apn string, family uint8, options *nas.PCO) (*nas.Message, error) {
	u.pti++
	req := nas.NewESM(nas.PDNConnectivityReq, 0, u.pti).SetU8(nas.FRequestType, 1).SetU8(nas.FPDNType, family).
		Set(nas.FAPN, nas.EncodeAPN(apn))
	if options != nil {
		req.Set(nas.FPCO, options.Encode())
	}
	if err := u.sendUL(req, nas.SHTIntegrityCiphered); err != nil {
		return nil, err
	}
	p, err := u.expect(isMsg(s1ap.ProcERABSetup, s1ap.Initiating), "E-RABSetupRequest")
	if err != nil {
		return nil, err
	}
	erabs, err := s1ap.DecERABList(p.Get(s1ap.IDERABToBeSetupListBearerSUReq), s1ap.KindSetupBearerReq)
	if err != nil || len(erabs) != 1 {
		return nil, fmt.Errorf("E-RAB setup list: %v", err)
	}
	act, err := u.openDL(erabs[0].NAS)
	if err != nil || act.Type != nas.ActDefaultBearerReq {
		return nil, fmt.Errorf("activate default bearer for %s: %v", apn, err)
	}
	if err := u.enb.send(s1ap.ERABSetupResponse(u.mmeID, u.enbID, []s1ap.ERAB{{ID: erabs[0].ID, Addr: ident.IPBytes(u.enb.ip), TEID: u.enb.teid.Add(1)}}, nil), 1); err != nil {
		return nil, err
	}
	return act, u.sendUL(nas.NewESM(nas.ActDefaultBearerAcc, act.EBI, act.PTI), nas.SHTIntegrityCiphered)
}

// acceptDedicated answers the network's dedicated bearer activation.
func (u *ueSim) acceptDedicated() (uint8, uint8, error) {
	p, err := u.expect(isMsg(s1ap.ProcERABSetup, s1ap.Initiating), "E-RABSetupRequest (dedicated)")
	if err != nil {
		return 0, 0, err
	}
	erabs, err := s1ap.DecERABList(p.Get(s1ap.IDERABToBeSetupListBearerSUReq), s1ap.KindSetupBearerReq)
	if err != nil || len(erabs) != 1 {
		return 0, 0, fmt.Errorf("E-RAB setup list: %v", err)
	}
	act, err := u.openDL(erabs[0].NAS)
	if err != nil || act.Type != nas.ActDedicatedBearerReq {
		return 0, 0, fmt.Errorf("activate dedicated bearer: %v", err)
	}
	q := nas.DecodeEPSQoS(act.Get(nas.FEPSQoS))
	if err := u.enb.send(s1ap.ERABSetupResponse(u.mmeID, u.enbID, []s1ap.ERAB{{ID: erabs[0].ID, Addr: ident.IPBytes(u.enb.ip), TEID: u.enb.teid.Add(1)}}, nil), 1); err != nil {
		return 0, 0, err
	}
	return act.EBI, q.QCI, u.sendUL(nas.NewESM(nas.ActDedicatedBearerAcc, act.EBI, act.PTI), nas.SHTIntegrityCiphered)
}

// acceptBearerRelease answers an E-RAB release with deactivation.
func (u *ueSim) acceptBearerRelease() (uint8, error) {
	p, err := u.expect(isMsg(s1ap.ProcERABRelease, s1ap.Initiating), "E-RABReleaseCommand")
	if err != nil {
		return 0, err
	}
	list, _ := s1ap.DecERABList(p.Get(s1ap.IDERABToBeReleasedList), s1ap.KindWithCause)
	deact, err := u.openDL(p.NASPDU())
	if err != nil || deact.Type != nas.DeactBearerReq {
		return 0, fmt.Errorf("deactivate bearer: %v", err)
	}
	var ids []uint8
	for _, r := range list {
		ids = append(ids, r.ID)
	}
	if err := u.enb.send(s1ap.ERABReleaseResponse(u.mmeID, u.enbID, ids), 1); err != nil {
		return 0, err
	}
	return deact.EBI, u.sendUL(nas.NewESM(nas.DeactBearerAcc, deact.EBI, deact.PTI), nas.SHTIntegrityCiphered)
}

// x2Handover moves the UE to target via PATH SWITCH REQUEST and checks {NH, NCC}.
func (u *ueSim) x2Handover(target *enbSim, bearers []uint8) error {
	newID := target.attachUE(u)
	var dl []s1ap.ERAB
	for _, b := range bearers {
		dl = append(dl, s1ap.ERAB{ID: b, Addr: ident.IPBytes(target.ip), TEID: target.teid.Add(1)})
	}
	caps := s1ap.UESecCaps{EEA: uint16(ueNetCap[0]<<1) << 8, EIA: uint16(ueNetCap[1]<<1) << 8}
	if err := target.send(s1ap.PathSwitchRequest(newID, u.mmeID, dl, target.ecgi, target.tai, caps), 1); err != nil {
		return err
	}
	old := u.enb
	u.enb, u.enbID = target, newID
	p, err := u.expect(func(p *s1ap.PDU) bool { return p.Code == s1ap.ProcPathSwitchRequest }, "PathSwitchRequestAcknowledge")
	if err != nil {
		return err
	}
	if p.Type != s1ap.Successful {
		c, _ := p.CauseIE()
		return fmt.Errorf("path switch failed: %s", c)
	}
	ncc, nh, err := s1ap.DecSecurityContext(p.Get(s1ap.IDSecurityContext))
	if err != nil {
		return err
	}
	if want := sec.NH(u.kasme, u.kenb); ncc != 1 || !bytes.Equal(nh, want) {
		return fmt.Errorf("unexpected {NH,NCC}: NCC %d", ncc)
	}
	old.mu.Lock()
	for id, x := range old.ues {
		if x == u {
			delete(old.ues, id)
		}
	}
	delete(old.paging, u.guti.MTMSI)
	old.mu.Unlock()
	target.mu.Lock()
	target.paging[u.guti.MTMSI] = u
	target.mu.Unlock()
	return nil
}

// s1Handover moves the UE from its current eNB to target via the MME.
func (u *ueSim) s1Handover(target *enbSim) error { return u.s1HandoverNCC(target, 2) }

// s1HandoverNCC runs an S1 handover with direct forwarding and checks the
// NCC the target eNB receives (wantNCC < 0 skips the check).
func (u *ueSim) s1HandoverNCC(target *enbSim, wantNCC int) error {
	return u.s1HandoverOpts(target, wantNCC, true, nil)
}

// s1HandoverOpts runs an S1 handover. Without a direct path the forwarding
// tunnels in HANDOVER COMMAND must point at the SGW (indirect forwarding).
func (u *ueSim) s1HandoverOpts(target *enbSim, wantNCC int, direct bool, sgwIP net.IP) error {
	src, srcID, srcMME := u.enb, u.enbID, u.mmeID
	tgt := s1ap.TargetENB{ENB: target.id, TAI: target.tai}
	if err := src.send(s1ap.HandoverRequired(srcMME, srcID, s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNS1IntraSystemHOTriggered},
		tgt, direct, sourceToTargetContainer(src, target)), 1); err != nil {
		return err
	}
	var req *s1ap.PDU
	select {
	case req = <-target.hoReq:
	case <-time.After(u.timeout):
		return errors.New("target eNB got no HANDOVER REQUEST")
	}
	newMME, _ := req.MMEUEID()
	erabs, err := s1ap.DecERABList(req.Get(s1ap.IDERABToBeSetupListHOReq), s1ap.KindHOReq)
	if err != nil || len(erabs) == 0 {
		return fmt.Errorf("HO request E-RABs: %v", err)
	}
	ncc, _, err := s1ap.DecSecurityContext(req.Get(s1ap.IDSecurityContext))
	if err != nil {
		return err
	}
	newID := target.attachUE(u)
	var adm []s1ap.ERAB
	for _, r := range erabs {
		adm = append(adm, s1ap.ERAB{ID: r.ID, Addr: ident.IPBytes(target.ip), TEID: target.teid.Add(1),
			DLAddr: ident.IPBytes(target.ip), DLTEID: target.teid.Add(1)})
	}
	if err := target.send(s1ap.HandoverRequestAcknowledge(newMME, newID, adm, targetToSourceContainer()), 1); err != nil {
		return err
	}
	cmd, err := u.expect(isMsg(s1ap.ProcHandoverPreparation, s1ap.Successful), "HandoverCommand")
	if err != nil {
		return err
	}
	fwd, _ := s1ap.DecERABList(cmd.Get(s1ap.IDERABSubjecttoDataForwardingList), s1ap.KindDataFwd)
	if len(fwd) != len(adm) {
		return fmt.Errorf("HO command carries %d forwarding tunnels, want %d", len(fwd), len(adm))
	}
	want := target.ip
	if !direct {
		want = sgwIP
	}
	for _, f := range fwd {
		if got := ident.IPFromBytes(f.DLAddr); !got.Equal(want) {
			return fmt.Errorf("E-RAB %d forwarded to %s, want %s", f.ID, got, want)
		}
	}
	st := s1ap.New(s1ap.Initiating, s1ap.ProcENBStatusTransfer, s1ap.Ignore).
		Add(s1ap.IDMMEUES1APID, s1ap.Reject, s1ap.EncMMEUEID(srcMME)).Add(s1ap.IDENBUES1APID, s1ap.Reject, s1ap.EncENBUEID(srcID)).
		Add(s1ap.IDENBStatusTransferTransparentContainer, s1ap.Reject, statusTransferContainer(erabs))
	if err := src.send(st, 1); err != nil {
		return err
	}
	u.enb, u.enbID, u.mmeID = target, newID, newMME
	if _, err := u.expect(isMsg(s1ap.ProcMMEStatusTransfer, s1ap.Initiating), "MMEStatusTransfer"); err != nil {
		return err
	}
	if err := target.send(s1ap.HandoverNotify(newMME, newID, target.ecgi, target.tai), 1); err != nil {
		return err
	}
	// The source eNB is told to release the old context.
	u.enb, u.enbID, u.mmeID = src, srcID, srcMME
	if err := u.awaitRelease(); err != nil {
		return fmt.Errorf("source release: %w", err)
	}
	u.enb, u.enbID, u.mmeID = target, newID, newMME
	src.mu.Lock()
	delete(src.paging, u.guti.MTMSI)
	src.mu.Unlock()
	target.mu.Lock()
	target.paging[u.guti.MTMSI] = u
	target.mu.Unlock()
	if wantNCC >= 0 && int(ncc) != wantNCC {
		return fmt.Errorf("S1 handover NCC %d, want %d", ncc, wantNCC)
	}
	return nil
}

// tauConnected sends a TRACKING AREA UPDATE REQUEST on the existing S1
// connection (as after a handover into another MME's area) and completes it.
func (u *ueSim) tauConnected() error {
	req := nas.NewEMM(nas.TAURequest).SetU8(nas.FUpdateType, 0).SetU8(nas.FNASKSI, u.sec.KSI).
		Set(nas.FOldGUTI, nas.EncodeEPSMobileIDGUTI(u.guti)).Set(nas.FUENetCap, u.netCap)
	if err := u.sendUL(req, nas.SHTIntegrity); err != nil {
		return err
	}
	acc, err := u.expectNAS(nas.TAUAccept)
	if err != nil {
		return err
	}
	if g := acc.Get(nas.FGUTI); g != nil {
		id, _ := nas.DecodeEPSMobileID(g)
		u.enb.mu.Lock()
		delete(u.enb.paging, u.guti.MTMSI)
		u.guti = id.GUTI
		u.enb.paging[u.guti.MTMSI] = u
		u.enb.mu.Unlock()
		return u.sendUL(nas.NewEMM(nas.TAUComplete), nas.SHTIntegrityCiphered)
	}
	return nil
}

// awaitPaging waits until any eNB pages the UE.
func (u *ueSim) awaitPaging() (*enbSim, error) {
	select {
	case e := <-u.paged:
		return e, nil
	case <-time.After(u.timeout):
		return nil, errors.New("UE was not paged")
	}
}
