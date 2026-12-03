package mme

import (
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/nas"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
	"lodestarnetworks.co.uk/mme/internal/sctp"
)

// ENB is one S1-MME association.
type ENB struct {
	m         *MME
	conn      *sctp.Conn
	addr      string
	connected time.Time

	mu    sync.RWMutex
	setup bool
	id    s1ap.GlobalENBID
	name  string
	tas   []s1ap.SupportedTA
	drx   uint8

	outStreams uint16
	ues        atomic.Int64
	closeOnce  sync.Once
}

// ENBInfo is the UI view of an eNodeB.
type ENBInfo struct {
	ID        string    `json:"id"`
	ENBID     uint32    `json:"enb_id"`
	PLMN      string    `json:"plmn"`
	Name      string    `json:"name"`
	Address   string    `json:"address"`
	TAs       []string  `json:"tas"`
	Connected time.Time `json:"connected_at"`
	UEs       int64     `json:"ues"`
	Streams   uint16    `json:"streams"`
}

// ENBs returns eNodeBs with a completed S1 setup.
func (m *MME) ENBs() []*ENB {
	m.enbMu.RLock()
	defer m.enbMu.RUnlock()
	out := make([]*ENB, 0, len(m.enbs))
	for e := range m.enbs {
		e.mu.RLock()
		ok := e.setup
		e.mu.RUnlock()
		if ok {
			out = append(out, e)
		}
	}
	return out
}

// ENBInfos returns UI snapshots of connected eNodeBs.
func (m *MME) ENBInfos() []ENBInfo {
	var out []ENBInfo
	for _, e := range m.ENBs() {
		e.mu.RLock()
		info := ENBInfo{ID: e.id.String(), ENBID: e.id.ID, PLMN: e.id.PLMN.String(), Name: e.name, Address: e.addr,
			Connected: e.connected, UEs: e.ues.Load(), Streams: e.outStreams}
		for _, ta := range e.tas {
			for _, p := range ta.PLMNs {
				info.TAs = append(info.TAs, fmt.Sprintf("%s/%d", p, ta.TAC))
			}
		}
		e.mu.RUnlock()
		out = append(out, info)
	}
	return out
}

// ENBInventoryEntry is the read-only OAM view of one connected eNodeB
// (GET /api/v1/enodeb). The field names match the VectorCore MME inventory
// that the cell broadcast control room reads.
type ENBInventoryEntry struct {
	GlobalENBID  string        `json:"global_enb_id"` // "<MCC><MNC>-<kind>-<id>", kind 0 macro, 1 home
	Name         string        `json:"enb_name"`
	RemoteAddr   string        `json:"remote_addr"` // S1-MME association peer, unique per eNodeB
	SupportedTAs []InventoryTA `json:"supported_tas"`
}

// InventoryTA is one tracking area from the eNodeB's S1 Setup.
type InventoryTA struct {
	TAC            uint16          `json:"TAC"`
	BroadcastPLMNs []InventoryPLMN `json:"BroadcastPLMNs"`
}

// InventoryPLMN is a broadcast PLMN of a tracking area.
type InventoryPLMN struct {
	MCC string `json:"MCC"`
	MNC string `json:"MNC"`
}

// ENBInventory returns every eNodeB with a completed S1 Setup, sorted by identity.
func (m *MME) ENBInventory() []ENBInventoryEntry {
	out := []ENBInventoryEntry{}
	for _, e := range m.ENBs() {
		e.mu.RLock()
		entry := ENBInventoryEntry{GlobalENBID: fmt.Sprintf("%s%s-%d-%d", e.id.PLMN.MCC(), e.id.PLMN.MNC(), e.id.Kind, e.id.ID),
			Name: e.name, RemoteAddr: e.addr, SupportedTAs: []InventoryTA{}}
		for _, ta := range e.tas {
			t := InventoryTA{TAC: ta.TAC, BroadcastPLMNs: []InventoryPLMN{}}
			for _, p := range ta.PLMNs {
				t.BroadcastPLMNs = append(t.BroadcastPLMNs, InventoryPLMN{MCC: p.MCC(), MNC: p.MNC()})
			}
			entry.SupportedTAs = append(entry.SupportedTAs, t)
		}
		e.mu.RUnlock()
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GlobalENBID < out[j].GlobalENBID })
	return out
}

func (e *ENB) label() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.name != "" {
		return e.name
	}
	if e.setup {
		return e.id.String()
	}
	return e.addr
}

func (e *ENB) close() { e.closeOnce.Do(func() { e.conn.Close() }) }

// send encodes and transmits p. UE-associated signalling is spread over
// streams 1..n-1; common procedures use stream 0 (TS 36.412).
func (e *ENB) send(p *s1ap.PDU, ueAssoc bool, ueID uint32) error {
	b := p.Encode()
	stream := uint16(0)
	if ueAssoc && e.outStreams > 1 {
		stream = 1 + uint16(ueID%uint32(e.outStreams-1))
	}
	e.m.met.s1.With("tx", p.Name()).Inc()
	_, err := e.conn.WriteMsg(b, stream, sctp.PPIDS1AP)
	if err != nil {
		e.m.log.Warn("S1AP send failed", "enb", e.label(), "msg", p.Name(), "err", err)
	}
	return err
}

func (m *MME) serveENB(c *sctp.Conn) {
	e := &ENB{m: m, conn: c, addr: c.RemoteAddr().String(), connected: time.Now()}
	_, e.outStreams = c.Streams()
	m.enbMu.Lock()
	m.enbs[e] = struct{}{}
	m.enbMu.Unlock()
	m.log.Info("SCTP association up", "peer", e.addr, "out_streams", e.outStreams)
	buf := make([]byte, 1<<16)
	for {
		n, info, err := c.ReadMsg(buf)
		if err != nil {
			break
		}
		if info.PPID != sctp.PPIDS1AP && info.PPID != 0 {
			m.log.Debug("ignoring non-S1AP PPID", "ppid", info.PPID)
			continue
		}
		p, err := s1ap.Decode(append([]byte(nil), buf[:n]...))
		if err != nil {
			m.log.Warn("undecodable S1AP PDU", "enb", e.label(), "err", err, "len", n)
			e.send(s1ap.ErrorIndication(nil, nil, s1ap.Cause{Group: s1ap.CauseProtocol, Value: s1ap.ProtoTransferSyntaxError}), false, 0)
			continue
		}
		m.met.s1.With("rx", p.Name()).Inc()
		e.dispatch(p)
	}
	m.enbMu.Lock()
	delete(m.enbs, e)
	m.enbMu.Unlock()
	e.close()
	m.log.Warn("SCTP association down", "enb", e.label(), "peer", e.addr)
	m.event("", "enb-down", "warning", e.label())
	for _, u := range m.ues.all() {
		u.post(&evS1Lost{enb: e})
	}
}

func (e *ENB) dispatch(p *s1ap.PDU) {
	e.mu.RLock()
	ready := e.setup
	e.mu.RUnlock()
	if !ready && !(p.Type == s1ap.Initiating && p.Code == s1ap.ProcS1Setup) {
		e.m.log.Warn("S1AP message before S1 setup", "peer", e.addr, "msg", p.Name())
		e.send(s1ap.ErrorIndication(nil, nil, s1ap.Cause{Group: s1ap.CauseProtocol, Value: s1ap.ProtoMsgNotCompatible}), false, 0)
		return
	}
	switch p.Type {
	case s1ap.Initiating:
		switch p.Code {
		case s1ap.ProcS1Setup:
			e.onS1Setup(p)
		case s1ap.ProcInitialUEMessage:
			e.onInitialUE(p)
		case s1ap.ProcPathSwitchRequest:
			e.onPathSwitch(p)
		case s1ap.ProcReset:
			e.onReset(p)
		case s1ap.ProcErrorIndication:
			c, _ := p.CauseIE()
			mme, _ := p.MMEUEID()
			e.m.log.Warn("error indication from eNB", "enb", e.label(), "cause", c.String(), "mme_ue_id", mme)
			if u, _ := e.m.ues.byMMEFrom(mme, e); u != nil && mme != 0 {
				u.post(&evS1{enb: e, pdu: p})
			}
		case s1ap.ProcENBConfigurationUpdate:
			e.onConfigUpdate(p)
		case s1ap.ProcPWSRestartIndication:
			if e.m.cfg.PWS.ExerciseOnly {
				e.forwardCBCNetworkIndication(p)
			} else {
				e.onPWSRestart()
			}
		case s1ap.ProcPWSFailureIndication:
			if e.m.cfg.PWS.ExerciseOnly {
				e.forwardCBCNetworkIndication(p)
			}
			e.m.log.Warn("eNB reports warning broadcast failure", "enb", e.label())
		case s1ap.ProcENBConfigurationTransfer:
			e.onConfigurationTransfer(p)
		case s1ap.ProcENBDirectInformationTransfer, s1ap.ProcCellTrafficTrace, s1ap.ProcTraceFailureIndication:
			e.m.log.Debug("informational S1AP message", "enb", e.label(), "msg", p.Name())
		default:
			e.toUE(p)
		}
	case s1ap.Successful, s1ap.Unsuccessful:
		switch p.Code {
		case s1ap.ProcWriteReplaceWarning, s1ap.ProcKill:
			if e.m.cfg.PWS.ExerciseOnly {
				e.recordCBCResponse(p)
			} else if p.Code == s1ap.ProcWriteReplaceWarning {
				e.onWarningResponse(p)
			}
		case s1ap.ProcReset, s1ap.ProcMMEConfigurationUpdate, s1ap.ProcOverloadStart:
			e.m.log.Info("S1AP response", "enb", e.label(), "msg", p.Name())
		default:
			e.toUE(p)
		}
	}
}

func (e *ENB) toUE(p *s1ap.PDU) {
	mmeID, ok := p.MMEUEID()
	if !ok {
		e.m.log.Warn("UE-associated S1AP message without MME-UE-S1AP-ID", "enb", e.label(), "msg", p.Name())
		return
	}
	u, foreign := e.m.ues.byMMEFrom(mmeID, e)
	if u == nil {
		if p.Code == s1ap.ProcUEContextRelease && p.Type == s1ap.Successful {
			return
		}
		var enbp *uint32
		if v, ok := p.ENBUEID(); ok {
			enbp = &v
		}
		unknown := s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNUnknownMMEUES1APID}
		if foreign {
			e.m.met.foreignS1.Inc()
			e.m.log.Warn("S1AP message for a UE on another eNB dropped", "enb", e.label(), "msg", p.Name(), "mme_ue_id", mmeID)
			unknown.Value = s1ap.RNUnknownPairUES1APID
		} else {
			e.m.log.Info("S1AP message for unknown UE", "enb", e.label(), "msg", p.Name(), "mme_ue_id", mmeID)
		}
		if p.Type == s1ap.Initiating && p.Code == s1ap.ProcUEContextResume && enbp != nil {
			e.send(s1ap.UEContextResumeFailure(mmeID, *enbp, unknown), true, mmeID)
			return
		}
		e.send(s1ap.ErrorIndication(&mmeID, enbp, unknown), true, mmeID)
		return
	}
	if p.Type == s1ap.Initiating && p.Code == s1ap.ProcUplinkNASTransport {
		enbID, _ := p.ENBUEID()
		ev := &evNAS{enb: e, enbID: enbID, mmeID: mmeID, pdu: p.NASPDU()}
		ev.tai, ev.hasTAI = p.TAIIE()
		ev.ecgi, _ = p.ECGIIE()
		u.post(ev)
		return
	}
	u.post(&evS1{enb: e, pdu: p})
}

func (e *ENB) onS1Setup(p *s1ap.PDU) {
	m := e.m
	id, err := s1ap.DecGlobalENBID(p.Get(s1ap.IDGlobalENBID))
	if err != nil {
		e.send(s1ap.S1SetupFailure(s1ap.Cause{Group: s1ap.CauseProtocol, Value: s1ap.ProtoAbstractSyntaxErrorReject}, -1), false, 0)
		return
	}
	tas, err := s1ap.DecSupportedTAs(p.Get(s1ap.IDSupportedTAs))
	if err != nil {
		e.send(s1ap.S1SetupFailure(s1ap.Cause{Group: s1ap.CauseProtocol, Value: s1ap.ProtoAbstractSyntaxErrorReject}, -1), false, 0)
		return
	}
	name, _ := s1ap.DecName(p.Get(s1ap.IDENBname))
	drx, _ := s1ap.DecPagingDRX(p.Get(s1ap.IDDefaultPagingDRX))
	served := false
	for _, ta := range tas {
		for _, pl := range ta.PLMNs {
			if m.servesTAI(ident.TAI{PLMN: pl, TAC: ta.TAC}) {
				served = true
			}
		}
	}
	if !served {
		m.log.Warn("S1 setup rejected: no served PLMN/TAC", "enb", id.String(), "name", name, "tas", tas)
		m.event("", "s1-setup", "failure", fmt.Sprintf("%s unknown PLMN/TAC", id))
		e.send(s1ap.S1SetupFailure(s1ap.Cause{Group: s1ap.CauseMisc, Value: s1ap.MiscUnknownPLMN}, 3), false, 0)
		return
	}
	// A new association replaces any previous one from the same eNB.
	for _, old := range m.ENBs() {
		old.mu.RLock()
		same := old != e && old.id == id
		old.mu.RUnlock()
		if same {
			m.log.Warn("eNB re-registered on a new association; dropping the old one", "enb", id.String())
			old.close()
		}
	}
	e.mu.Lock()
	e.setup, e.id, e.name, e.tas, e.drx = true, id, name, tas, drx
	e.mu.Unlock()
	cap := m.cfg.MME.RelativeCapacity
	if m.draining.Load() {
		cap = 0
	}
	e.send(s1ap.S1SetupResponse(m.cfg.MME.Name, m.servedGUMMEIs(), cap), false, 0)
	if m.overloaded.Load() {
		e.send(s1ap.OverloadStart(s1ap.OverloadRejectNonEmergencyMODT, m.gummeis), false, 0)
	}
	m.log.Info("S1 setup complete", "enb", id.String(), "name", name, "peer", e.addr, "tas", len(tas))
	m.event("", "s1-setup", "success", fmt.Sprintf("%s %s", id, name))
}

func (e *ENB) onConfigUpdate(p *s1ap.PDU) {
	e.mu.Lock()
	if b := p.Get(s1ap.IDENBname); b != nil {
		if n, err := s1ap.DecName(b); err == nil {
			e.name = n
		}
	}
	if b := p.Get(s1ap.IDSupportedTAs); b != nil {
		if t, err := s1ap.DecSupportedTAs(b); err == nil {
			e.tas = t
		}
	}
	if b := p.Get(s1ap.IDDefaultPagingDRX); b != nil {
		if d, err := s1ap.DecPagingDRX(b); err == nil {
			e.drx = d
		}
	}
	e.mu.Unlock()
	e.send(s1ap.ENBConfigurationUpdateAck(), false, 0)
}

func (e *ENB) onReset(p *s1ap.PDU) {
	all, conns, err := s1ap.DecResetType(p.Get(s1ap.IDResetType))
	if err != nil {
		e.send(s1ap.ErrorIndication(nil, nil, s1ap.Cause{Group: s1ap.CauseProtocol, Value: s1ap.ProtoAbstractSyntaxErrorReject}), false, 0)
		return
	}
	e.m.log.Warn("S1 reset from eNB", "enb", e.label(), "all", all, "connections", len(conns))
	if all {
		for _, u := range e.m.ues.all() {
			u.post(&evS1Lost{enb: e})
		}
		e.send(s1ap.ResetAcknowledge(nil), false, 0)
		return
	}
	for _, c := range conns {
		if c.MMEUEID != nil {
			if u := e.m.ues.byMME(*c.MMEUEID); u != nil {
				u.post(&evS1Lost{enb: e, mmeID: *c.MMEUEID})
			}
		}
	}
	e.send(s1ap.ResetAcknowledge(conns), false, 0)
}

func (e *ENB) onInitialUE(p *s1ap.PDU) {
	m := e.m
	enbID, ok := p.ENBUEID()
	pdu := p.NASPDU()
	if !ok || pdu == nil {
		e.send(s1ap.ErrorIndication(nil, nil, s1ap.Cause{Group: s1ap.CauseProtocol, Value: s1ap.ProtoAbstractSyntaxErrorReject}), false, 0)
		return
	}
	ev := &evNAS{initial: true, enb: e, enbID: enbID, pdu: pdu}
	ev.tai, ev.hasTAI = p.TAIIE()
	ev.ecgi, _ = p.ECGIIE()
	if b := p.Get(s1ap.IDRRCEstablishmentCause); b != nil {
		ev.rrc, _ = s1ap.DecRRCCause(b)
	}
	if b := p.Get(s1ap.IDSTMSI); b != nil {
		if s, err := s1ap.DecSTMSI(b); err == nil {
			ev.stmsi = &s
		}
	}
	u := m.identifyUE(pdu, ev.stmsi)
	ev.mmeID = m.allocMMEID()
	m.ues.bindMME(ev.mmeID, u, e)
	u.post(ev)
}

// identifyUE finds the context an initial NAS message belongs to, from the
// S-TMSI or the identity inside the (possibly integrity-protected) message.
func (m *MME) identifyUE(pdu []byte, stmsi *s1ap.STMSI) *UE {
	if stmsi != nil && stmsi.MMEC == m.cfg.MME.Code {
		if u := m.ues.byMTMSI(stmsi.MTMSI); u != nil {
			return u
		}
	}
	var plain []byte
	switch nas.SecurityHeaderType(pdu) {
	case nas.SHTPlain:
		plain = pdu
	case nas.SHTIntegrity, nas.SHTIntegrityNew:
		plain = nas.UnverifiedPlain(pdu)
	}
	if plain != nil {
		if msg, err := nas.Decode(plain, false); err == nil {
			var idb []byte
			switch msg.Type {
			case nas.AttachRequest, nas.DetachRequest:
				idb = msg.Get(nas.FEPSMobileID)
			case nas.TAURequest:
				idb = msg.Get(nas.FOldGUTI)
			}
			if idb != nil {
				if id, err := nas.DecodeEPSMobileID(idb); err == nil {
					switch id.Type {
					case nas.IDGUTI:
						if m.ownsGUTI(id.GUTI) {
							if u := m.ues.byMTMSI(id.GUTI.MTMSI); u != nil {
								return u
							}
						}
					case nas.IDIMSI:
						if u := m.ues.byIMSI(id.Digits); u != nil {
							return u
						}
					}
				}
			}
		}
	}
	return m.ues.create(m)
}

func (e *ENB) onPathSwitch(p *s1ap.PDU) {
	src, err := s1ap.DecMMEUEID(p.Get(s1ap.IDSourceMMEUES1APID))
	enbID, _ := p.ENBUEID()
	u := e.m.ues.byMME(src)
	if err != nil || u == nil {
		e.send(s1ap.PathSwitchRequestFailure(src, enbID, s1ap.Cause{Group: s1ap.CauseRadioNetwork, Value: s1ap.RNUnknownMMEUES1APID}), true, src)
		return
	}
	u.post(&evS1{enb: e, pdu: p})
}

// enbsForTAIs returns eNodeBs advertising any of the TAIs.
func (m *MME) enbsForTAIs(tais []ident.TAI) []*ENB {
	want := map[ident.TAI]bool{}
	for _, t := range tais {
		want[t] = true
	}
	var out []*ENB
	for _, e := range m.ENBs() {
		e.mu.RLock()
		hit := false
		for _, ta := range e.tas {
			for _, p := range ta.PLMNs {
				if want[ident.TAI{PLMN: p, TAC: ta.TAC}] {
					hit = true
				}
			}
		}
		e.mu.RUnlock()
		if hit {
			out = append(out, e)
		}
	}
	return out
}

func (m *MME) findENB(id s1ap.GlobalENBID) *ENB {
	for _, e := range m.ENBs() {
		e.mu.RLock()
		match := e.id == id
		e.mu.RUnlock()
		if match {
			return e
		}
	}
	return nil
}
