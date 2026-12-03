package mme

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"slices"
	"sync"
	"time"

	"lodestarnetworks.co.uk/mme/internal/aper"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/pws"
	"lodestarnetworks.co.uk/mme/internal/pws/sbcap"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
	"lodestarnetworks.co.uk/mme/internal/sctp"
)

// cbcSession serialises a response before any resulting indication and binds
// completions to this association, even when the same peer reconnects.
type cbcSession struct {
	mu   sync.Mutex
	send func([]byte) error
}

type cbcTransactionKey struct {
	proc       uint8
	id, serial [2]byte
}

type cbcTransaction struct {
	key     cbcTransactionKey
	session *cbcSession
	pending map[*ENB]bool
	areas   []sbcap.AreaList
	empty   [][]byte
	timer   *time.Timer
	armed   bool
	// silent transactions are tracked only for delivery evidence: the CBC
	// did not ask for a Write-Replace or Stop Warning Indication.
	silent bool
}

// warningIdentity is the evidence-log name of a warning: "0:<message id>:<serial>".
func (k cbcTransactionKey) warningIdentity() string {
	return fmt.Sprintf("0:%02x%02x:%02x%02x", k.id[0], k.id[1], k.serial[0], k.serial[1])
}

// pwsEvidenceLog records one delivery-evidence line (pws.evidence_log) and
// mirrors it into the service log.
func (m *MME) pwsEvidenceLog(msg string, args ...any) {
	if m.pwsEvidence != nil {
		m.pwsEvidence.Info(msg, args...)
	}
	m.log.Info(msg, args...)
}

func (m *MME) cbcPeerAllowed(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, peer := range m.cfg.PWS.SBcAllowedPeers {
		if net.ParseIP(peer).Equal(ip) {
			return true
		}
	}
	return len(m.cfg.PWS.SBcAllowedPeers) == 0
}

func (m *MME) serveExerciseCBC(c *sctp.Conn) {
	ctx, cancel := context.WithCancel(m.ctx)
	defer cancel()
	out := make(chan []byte, 64)
	s := &cbcSession{send: func(payload []byte) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case out <- payload:
			return nil
		default:
			c.Close()
			return fmt.Errorf("CBC outbound queue full")
		}
	}}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case b := <-out:
				if _, err := c.WriteMsg(b, 0, sbcPPID); err != nil {
					c.Close()
					return
				}
			}
		}
	}()
	m.warn.mu.Lock()
	if m.warn.cbc == nil {
		m.warn.cbc = make(map[*cbcSession]bool)
		m.warn.pending = make(map[cbcTransactionKey]*cbcTransaction)
	}
	m.warn.cbc[s] = true
	m.warn.mu.Unlock()
	defer func() {
		m.warn.mu.Lock()
		delete(m.warn.cbc, s)
		for key, tx := range m.warn.pending {
			if tx.session == s {
				if tx.timer != nil {
					tx.timer.Stop()
				}
				delete(m.warn.pending, key)
			}
		}
		m.warn.mu.Unlock()
	}()
	buf := make([]byte, 65536)
	for {
		n, info, err := c.ReadMsg(buf)
		if err != nil {
			return
		}
		if info.PPID != sbcPPID {
			continue
		}
		s.mu.Lock()
		payload := m.processExerciseCBC(s, buf[:n])
		if len(payload) > 0 {
			err = s.send(payload)
		}
		s.mu.Unlock()
		if err != nil {
			return
		}
	}
}

func (m *MME) processExerciseCBC(s *cbcSession, data []byte) []byte {
	d := sbcap.DecideInbound(data)
	if !d.Continue {
		switch d.Response {
		case sbcap.ResponseClass1:
			p, _ := sbcap.Decode(data)
			id, serial, ok := sbcap.WarningIdentity(p)
			if ok && d.Diagnostics != nil {
				b, _ := sbcap.BuildWarningResponseWithDiagnostics(d.Procedure, id, serial, d.Cause, *d.Diagnostics)
				return b
			}
		case sbcap.ResponseErrorIndication:
			b, _ := sbcap.BuildErrorIndicationWithDiagnostics(d.Cause, d.Diagnostics)
			return b
		}
		return nil
	}
	req := d.Request
	targets, pdu, err := m.exerciseS1Request(d.Procedure, req)
	cause := uint8(0)
	if err != nil {
		cause = 2 // parameter-value-invalid
	} else if !m.queueExercise(s, d.Procedure, req, targets, pdu) {
		cause = 4 // tracking-area-not-valid / no routable target
	}
	if d.Diagnostics != nil {
		b, _ := sbcap.BuildWarningResponseWithDiagnostics(d.Procedure, req.MessageIdentifier, req.SerialNumber, cause, *d.Diagnostics)
		return b
	}
	b, _ := sbcap.BuildWarningResponse(d.Procedure, req.MessageIdentifier, req.SerialNumber, cause, nil)
	return b
}

// The CBC validates CAP status, sender and its durable operator receipt before
// emitting SBc. Ordinary Exercises and the separately commissioned one-shot
// operator profile both require a concrete area at this boundary.
type exerciseArea struct {
	tais  []ident.TAI
	cells []ident.ECGI
}

func (a *exerciseArea) serves(e *ENB) bool {
	if len(a.tais) != 0 {
		return e.servesAny(a.tais)
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	// The registered global eNB identity supplies the high bits of the ECI.
	// Macro, home, short macro and long macro identities use 20,28,18,21 bits.
	if e.id.Kind > 3 {
		return false
	}
	shift := [4]uint{8, 0, 10, 7}[e.id.Kind]
	for _, cell := range a.cells {
		if cell.PLMN == e.id.PLMN && cell.ECI>>shift == e.id.ID {
			return true
		}
	}
	return false
}

func (m *MME) exerciseS1Request(proc uint8, req *sbcap.WarningRequest) (*exerciseArea, *s1ap.PDU, error) {
	id := binary.BigEndian.Uint16(req.MessageIdentifier[:])
	sn := binary.BigEndian.Uint16(req.SerialNumber[:])
	const operatorExerciseID = 0x1114
	operator := id == operatorExerciseID && len(m.cfg.PWS.OperatorExerciseTAIs) > 0
	if (!operator && id != pws.Categories["exercise"]) || req.StopAll || len(req.GlobalENBID) != 0 {
		return nil, nil, fmt.Errorf("guarded CBC requires a targeted Exercise")
	}
	raw := req.WarningAreaList
	if len(raw) < 3 {
		return nil, nil, fmt.Errorf("missing mandatory warning area")
	}
	targets := &exerciseArea{}
	n := 1 + int(binary.BigEndian.Uint16(raw[1:3]))
	switch raw[0] {
	case 0x20: // aligned trackingAreaListForWarning
		if len(raw) != 3+6*n || (len(req.TAIList) > 0 && !bytes.Equal(req.TAIList, raw[1:])) {
			return nil, nil, fmt.Errorf("invalid or inconsistent tracking-area lists")
		}
		areas, err := sbcap.DecodeTAIList(raw[1:])
		if err != nil {
			return nil, nil, err
		}
		for _, area := range areas {
			tai := ident.TAI{PLMN: ident.PLMN(area.PLMN), TAC: area.TAC}
			if !m.servesTAI(tai) || (operator && !slices.Contains(m.cfg.PWS.OperatorExerciseTAIs, tai.String())) {
				return nil, nil, fmt.Errorf("unapproved exercise TAI")
			}
			targets.tais = append(targets.tais, tai)
		}
	case 0x00: // aligned cellIDList
		if operator || len(req.TAIList) != 0 || len(raw) < 3+7*n {
			return nil, nil, fmt.Errorf("unauthorised or invalid cell target")
		}

		cells, err := sbcap.DecodeECGIList(raw[1:])
		if err != nil {
			return nil, nil, err
		}
		for _, cell := range cells {
			ecgi := ident.ECGI{PLMN: ident.PLMN(cell.PLMN), ECI: cell.Cell}
			if m.operatorForPLMN(ecgi.PLMN) == nil {
				return nil, nil, fmt.Errorf("unserved cell PLMN")
			}
			targets.cells = append(targets.cells, ecgi)
		}
	default:
		return nil, nil, fmt.Errorf("unsupported warning scope")
	}
	if proc == sbcStopWarning {
		return targets, s1ap.KillRequest(id, sn, raw, false), nil
	}
	dcs := req.IEs[sbcap.IEDataCodingScheme]
	payload := req.IEs[sbcap.IEWarningMessageContent]
	if len(dcs) != 1 || len(payload) == 0 || req.RepetitionPeriod == nil || req.NumberOfBroadcasts == nil {
		return nil, nil, fmt.Errorf("incomplete Exercise request")
	}
	r := aper.NewReader(payload)
	content, err := r.GetOctetString(1, 9600, false)
	if err != nil || r.Remaining() != 0 {
		return nil, nil, fmt.Errorf("invalid Exercise warning content")
	}
	rep := uint32(*req.RepetitionPeriod)
	if req.ExtendedRepetitionPeriod != nil {
		rep = *req.ExtendedRepetitionPeriod
	}
	if operator && (*req.NumberOfBroadcasts != 1 || rep != 30 || req.ExtendedRepetitionPeriod != nil) {
		return nil, nil, fmt.Errorf("operator exercise requires one broadcast and a 30 second repetition period")
	}
	return targets, s1ap.WriteReplaceWarningRequest(s1ap.Warning{
		MessageID: id, SerialNumber: sn, AreaRaw: raw, DCS: dcs[0], Content: content,
		Repetition: rep, Broadcasts: *req.NumberOfBroadcasts, Concurrent: req.ConcurrentWarning,
	}), nil
}

func (m *MME) queueExercise(s *cbcSession, proc uint8, req *sbcap.WarningRequest, areas *exerciseArea, p *s1ap.PDU) bool {
	var targets []*ENB
	for _, e := range m.ENBs() {
		if areas.serves(e) {
			targets = append(targets, e)
		}
	}
	if len(targets) == 0 {
		return false
	}
	key := cbcTransactionKey{proc, req.MessageIdentifier, req.SerialNumber}
	var tx *cbcTransaction
	m.warn.mu.Lock()
	busy := m.warn.pending[key] != nil || len(m.warn.pending) >= 128
	if req.SendIndication && busy {
		m.warn.mu.Unlock()
		return false
	}
	if !busy {
		// Every exercise is tracked so its per-eNodeB responses can be
		// recorded; only an indicated one reports back to the CBC.
		tx = &cbcTransaction{key: key, session: s, pending: make(map[*ENB]bool, len(targets)), silent: !req.SendIndication}
		for _, e := range targets {
			tx.pending[e] = true
		}
		m.warn.pending[key] = tx
	}
	m.warn.mu.Unlock()
	sent := 0
	for _, e := range targets {
		if err := e.send(p, false, 0); err == nil {
			sent++
		} else if tx != nil {
			m.warn.mu.Lock()
			delete(tx.pending, e)
			m.warn.mu.Unlock()
		}
	}
	if tx != nil {
		m.warn.mu.Lock()
		if sent == 0 {
			delete(m.warn.pending, key)
		} else {
			tx.armed = true
			if len(tx.pending) == 0 {
				m.finishExerciseLocked(tx)
			} else {
				tx.timer = time.AfterFunc(15*time.Second, func() {
					m.warn.mu.Lock()
					if m.warn.pending[key] == tx {
						m.finishExerciseLocked(tx)
					}
					m.warn.mu.Unlock()
				})
			}
		}
		m.warn.mu.Unlock()
	}
	return sent > 0
}

func (e *ENB) recordCBCResponse(p *s1ap.PDU) {
	msg, sn := p.Get(s1ap.IDMessageIdentifier), p.Get(s1ap.IDSerialNumber)
	if len(msg) != 2 || len(sn) != 2 {
		return
	}
	key := cbcTransactionKey{sbcWriteReplaceWarning, [2]byte(msg), [2]byte(sn)}
	areaID := s1ap.IDBroadcastCompletedAreaList
	if p.Code == s1ap.ProcKill {
		key.proc = sbcStopWarning
		areaID = s1ap.IDBroadcastCancelledAreaList
	}
	m := e.m
	m.warn.mu.Lock()
	defer m.warn.mu.Unlock()
	tx := m.warn.pending[key]
	if tx == nil || !tx.pending[e] {
		return
	}
	asn1Type := "BroadcastCompletedAreaList"
	if key.proc == sbcStopWarning {
		asn1Type = "BroadcastCancelledAreaList"
	}
	if p.Type == s1ap.Successful {
		if b := p.Get(areaID); b != nil {
			var area sbcap.AreaList
			var err error
			if key.proc == sbcStopWarning {
				area, err = sbcap.DecodeS1CancelledAreaList(b)
			} else {
				area, err = sbcap.DecodeS1CompletedAreaList(b)
			}
			if err != nil {
				return
			}
			tx.areas = append(tx.areas, area)
			m.pwsEvidenceLog("s1ap: PWS response area decoded", "responding_enb", e.addr, "enb", e.label(),
				"source_asn1_type", asn1Type, "area_entries", len(area.Cells)+len(area.Groups)+len(area.TAIGroups)+len(area.EAIGroups))
		} else if key.proc == sbcStopWarning {
			e.mu.RLock()
			id := s1ap.EncGlobalENBID(e.id)
			e.mu.RUnlock()
			tx.empty = append(tx.empty, id)
		}
	}
	outcome := "successful"
	if p.Type != s1ap.Successful {
		outcome = "unsuccessful"
	}
	m.pwsEvidenceLog("s1ap: PWS response matched transaction", "responding_enb", e.addr, "enb", e.label(),
		"warning_identity", key.warningIdentity(), "procedure", s1ap.ProcName(p.Code), "outcome", outcome)
	delete(tx.pending, e)
	if tx.armed && len(tx.pending) == 0 {
		m.finishExerciseLocked(tx)
	}
}

// Caller holds warn.mu. Detach the transaction before releasing the lock so
// a duplicate response or a reconnect cannot report it twice.
func (m *MME) finishExerciseLocked(tx *cbcTransaction) {
	delete(m.warn.pending, tx.key)
	if tx.timer != nil {
		tx.timer.Stop()
	}
	reason := "all-responses"
	if len(tx.pending) > 0 {
		reason = "timeout"
	}
	m.pwsEvidenceLog("s1ap: PWS transaction complete", "warning_identity", tx.key.warningIdentity(),
		"completion_reason", reason, "unanswered_enbs", len(tx.pending))
	if tx.silent {
		return
	}
	go func() {
		stop := tx.key.proc == sbcStopWarning
		area := sbcap.MergeAreaLists(tx.areas, stop)
		var b, empty []byte
		var err error
		if len(area.Cells) > 0 {
			if stop {
				b, err = sbcap.EncodeCancelledAreaList(area)
			} else {
				b, err = sbcap.EncodeCompletedAreaList(area)
			}
		}
		if err == nil && len(tx.empty) > 0 {
			empty, err = sbcap.EncodeBroadcastEmptyAreaList(tx.empty)
		}
		if err != nil {
			return
		}
		out, err := sbcap.BuildWarningIndicationWithEmptyAreaList(tx.key.proc, tx.key.id, tx.key.serial, b, empty)
		if err != nil {
			return
		}
		tx.session.mu.Lock()
		defer tx.session.mu.Unlock()
		if err = tx.session.send(out); err != nil {
			m.log.Warn("CBC indication write failed", "error", err)
		}
	}()
}

func (e *ENB) forwardCBCNetworkIndication(p *s1ap.PDU) {
	values := make(map[uint16][]byte, len(p.IEs))
	for _, ie := range p.IEs {
		if _, exists := values[ie.ID]; exists {
			return
		}
		values[ie.ID] = ie.Value
	}
	// A network indication describes the reporting eNodeB itself.
	e.mu.RLock()
	id := s1ap.EncGlobalENBID(e.id)
	e.mu.RUnlock()
	if !bytes.Equal(values[s1ap.IDGlobalENBID], id) {
		return
	}
	b, err := sbcap.BuildPWSNetworkIndication(p.Code, values)
	if err != nil {
		return
	}
	m := e.m
	m.warn.mu.Lock()
	var peers []*cbcSession
	for s := range m.warn.cbc {
		peers = append(peers, s)
	}
	m.warn.mu.Unlock()
	for _, s := range peers {
		s.mu.Lock()
		err = s.send(b)
		s.mu.Unlock()
		if err != nil {
			m.log.Warn("CBC network indication write failed", "error", err)
		}
	}
}
