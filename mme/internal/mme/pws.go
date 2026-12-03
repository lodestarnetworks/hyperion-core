package mme

// Public warnings (TS 23.041): CMAS / EU-Alert and ETWS broadcasts to eNBs,
// started from the management UI (the MME acting as its own cell broadcast
// centre) or by a Cell Broadcast Centre over SBc-AP (TS 29.168).

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/mme/internal/aper"
	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/pws"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
	"lodestarnetworks.co.uk/mme/internal/sctp"
)

// Warning is an active warning broadcast.
type Warning struct {
	MessageID    uint16    `json:"message_id"`
	SerialNumber uint16    `json:"serial_number"`
	Category     string    `json:"category,omitempty"`
	Text         string    `json:"text,omitempty"`
	TAIs         []string  `json:"tais,omitempty"`
	Repetition   uint32    `json:"repetition_sec"`
	Broadcasts   uint16    `json:"broadcasts"`
	Source       string    `json:"source"`
	Started      time.Time `json:"started"`
	ENBs         int       `json:"enbs"`
	Confirmed    int       `json:"confirmed"`

	req s1ap.Warning
}

func (w *Warning) key() uint32 { return uint32(w.MessageID)<<16 | uint32(w.SerialNumber) }

type warningSet struct {
	mu      sync.Mutex
	active  map[uint32]*Warning
	code    uint16
	cbc     map[*cbcSession]bool
	pending map[cbcTransactionKey]*cbcTransaction
}

// WarningRequest is a warning submitted from the management UI or API.
type WarningRequest struct {
	Category   string   `json:"category"`
	Text       string   `json:"text"`
	TACs       []string `json:"tacs"` // ranges; empty sends to every tracking area
	Repetition uint32   `json:"repetition_sec"`
	Broadcasts uint16   `json:"broadcasts"`
}

// SendWarning starts a warning broadcast from the UI or API.
func (m *MME) SendWarning(r WarningRequest) (*Warning, error) {
	if m.cfg.PWS.ExerciseOnly {
		return nil, errors.New("submit exercise warnings through the configured CBC")
	}
	id, ok := pws.Categories[strings.ToLower(r.Category)]
	if !ok {
		return nil, fmt.Errorf("unknown warning category %q", r.Category)
	}
	dcs, content, err := pws.Content(r.Text)
	if err != nil {
		return nil, err
	}
	var tais []ident.TAI
	if len(r.TACs) > 0 {
		for _, t := range r.TACs {
			if _, _, err := config.ParseRange(t); err != nil {
				return nil, fmt.Errorf("tacs: %w", err)
			}
		}
		for _, e := range m.ENBs() {
			e.mu.RLock()
			for _, ta := range e.tas {
				if config.InRanges(r.TACs, ta.TAC) {
					for _, p := range ta.PLMNs {
						tais = appendTAI(tais, ident.TAI{PLMN: p, TAC: ta.TAC})
					}
				}
			}
			e.mu.RUnlock()
		}
		if len(tais) == 0 {
			return nil, errors.New("no connected eNodeB serves those tracking areas")
		}
	}
	if r.Repetition == 0 {
		r.Repetition = 60
	}
	scope := uint8(pws.ScopePLMN)
	if len(tais) > 0 {
		scope = pws.ScopeTA
	}
	m.warn.mu.Lock()
	m.warn.code = (m.warn.code + 1) & 0x3ff
	code := m.warn.code
	m.warn.mu.Unlock()
	w := &Warning{MessageID: id, SerialNumber: pws.SerialNumber(scope, code, 0), Category: strings.ToLower(r.Category),
		Text: r.Text, Repetition: r.Repetition, Broadcasts: r.Broadcasts, Source: "management UI",
		req: s1ap.Warning{TAIs: tais, Repetition: r.Repetition, Broadcasts: r.Broadcasts, DCS: dcs, Content: content,
			Concurrent: !pws.IsETWS(id)}}
	if pws.IsETWS(id) {
		w.req.WarningType = pws.WarningType(id)
	}
	m.startWarning(w)
	return w, nil
}

func appendTAI(list []ident.TAI, t ident.TAI) []ident.TAI {
	for _, x := range list {
		if x == t {
			return list
		}
	}
	return append(list, t)
}

// enbServes reports whether an eNB serves any of the TAIs (all if none).
func (e *ENB) servesAny(tais []ident.TAI) bool {
	if len(tais) == 0 {
		return true
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, ta := range e.tas {
		for _, p := range ta.PLMNs {
			for _, t := range tais {
				if t.PLMN == p && t.TAC == ta.TAC {
					return true
				}
			}
		}
	}
	return false
}

// startWarning records the warning and sends WRITE-REPLACE WARNING to the
// eNBs in its area. It returns requested TAIs no eNB serves.
func (m *MME) startWarning(w *Warning) []ident.TAI {
	w.req.MessageID, w.req.SerialNumber = w.MessageID, w.SerialNumber
	w.Started = time.Now()
	for _, t := range w.req.TAIs {
		w.TAIs = append(w.TAIs, t.String())
	}
	enbs := m.ENBs()
	for _, e := range enbs {
		if e.servesAny(w.req.TAIs) {
			e.send(s1ap.WriteReplaceWarningRequest(w.req), false, 0)
			w.ENBs++
		}
	}
	var unknown []ident.TAI
	for _, t := range w.req.TAIs {
		served := false
		for _, e := range enbs {
			if e.servesAny([]ident.TAI{t}) {
				served = true
				break
			}
		}
		if !served {
			unknown = append(unknown, t)
		}
	}
	m.warn.mu.Lock()
	m.warn.active[w.key()] = w
	m.warn.mu.Unlock()
	m.met.procs.With("warning", "broadcast").Inc()
	m.log.Warn("public warning broadcast", "message_id", w.MessageID, "serial", fmt.Sprintf("%04x", w.SerialNumber),
		"category", w.Category, "source", w.Source, "enbs", w.ENBs)
	m.event("", "warning", "broadcast", fmt.Sprintf("message %d serial %04x to %d eNB(s) from %s", w.MessageID, w.SerialNumber, w.ENBs, w.Source))
	return unknown
}

// StopWarning stops a broadcast on every eNB (KILL).
func (m *MME) StopWarning(msgID, serial uint16) error {
	if m.cfg.PWS.ExerciseOnly {
		return errors.New("cancel exercise warnings through the configured CBC")
	}
	m.warn.mu.Lock()
	w := m.warn.active[uint32(msgID)<<16|uint32(serial)]
	delete(m.warn.active, uint32(msgID)<<16|uint32(serial))
	m.warn.mu.Unlock()
	if w == nil {
		return errors.New("no such active warning")
	}
	for _, e := range m.ENBs() {
		if e.servesAny(w.req.TAIs) {
			e.send(s1ap.KillRequest(msgID, serial, nil, false), false, 0)
		}
	}
	m.event("", "warning", "stopped", fmt.Sprintf("message %d serial %04x", msgID, serial))
	return nil
}

// Warnings lists active warnings.
func (m *MME) Warnings() []Warning {
	m.warn.mu.Lock()
	defer m.warn.mu.Unlock()
	out := make([]Warning, 0, len(m.warn.active))
	for _, w := range m.warn.active {
		out = append(out, *w)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Started.Before(out[j].Started) })
	return out
}

// onWarningResponse counts eNB confirmations.
func (e *ENB) onWarningResponse(p *s1ap.PDU) {
	id, err1 := s1ap.DecBit16(p.Get(s1ap.IDMessageIdentifier))
	sn, err2 := s1ap.DecBit16(p.Get(s1ap.IDSerialNumber))
	if err1 != nil || err2 != nil {
		return
	}
	m := e.m
	m.warn.mu.Lock()
	if w := m.warn.active[uint32(id)<<16|uint32(sn)]; w != nil && p.Type == s1ap.Successful {
		w.Confirmed++
	}
	m.warn.mu.Unlock()
	if p.Type == s1ap.Unsuccessful {
		m.log.Warn("eNB refused a warning broadcast", "enb", e.label(), "message_id", id)
	}
}

// onPWSRestart re-sends active warnings to an eNB that restarted
// broadcasting (TS 23.041 9.1.3.5).
func (e *ENB) onPWSRestart() {
	m := e.m
	m.warn.mu.Lock()
	var again []s1ap.Warning
	for _, w := range m.warn.active {
		if e.servesAny(w.req.TAIs) {
			again = append(again, w.req)
		}
	}
	m.warn.mu.Unlock()
	for _, w := range again {
		e.send(s1ap.WriteReplaceWarningRequest(w), false, 0)
	}
	m.log.Info("PWS restart from eNB: warnings re-sent", "enb", e.label(), "warnings", len(again))
}

// ---- SBc-AP (MME side, TS 29.168) ----

const (
	sbcPPID                = 24
	sbcWriteReplaceWarning = 0
	sbcStopWarning         = 1
	sbcErrorIndication     = 2

	sbcIDCause               uint16 = 1
	sbcIDDataCodingScheme    uint16 = 3
	sbcIDMessageIdentifier   uint16 = 5
	sbcIDNumberOfBroadcasts  uint16 = 7
	sbcIDRepetitionPeriod    uint16 = 10
	sbcIDSerialNumber        uint16 = 11
	sbcIDListOfTAIs          uint16 = 14
	sbcIDWarningAreaList     uint16 = 15
	sbcIDWarningContent      uint16 = 16
	sbcIDWarningType         uint16 = 18
	sbcIDConcurrent          uint16 = 20
	sbcIDUnknownTAList       uint16 = 22
	sbcCauseAccepted                = 0
	sbcCauseMissingMandatory        = 6
	sbcCauseNotIdentified           = 3
)

// startSBc listens for Cell Broadcast Centres.
func (m *MME) startSBc() error {
	if !m.cfg.PWS.SBcEnabled {
		return nil
	}
	port := m.cfg.PWS.SBcPort
	if port == 0 {
		port = 29168
	}
	addrs := m.res.S1IPs
	if m.cfg.PWS.SBcAddress != "" {
		addrs = []net.IP{net.ParseIP(m.cfg.PWS.SBcAddress)}
	}
	ln, err := sctp.Listen(addrs, port, sctp.Config{OutStreams: 2, InStreams: 2})
	if err != nil {
		return fmt.Errorf("SBc listen: %w", err)
	}
	go func() {
		<-m.ctx.Done()
		ln.Close()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			host, _, err := net.SplitHostPort(c.RemoteAddr().String())
			if err != nil || !m.cbcPeerAllowed(net.ParseIP(host)) {
				c.Close()
				continue
			}
			go m.serveCBC(c)
		}
	}()
	m.log.Info("SBc-AP listening for cell broadcast centres", "port", port)
	return nil
}

func (m *MME) serveCBC(c *sctp.Conn) {
	defer c.Close()
	closeOnStop := context.AfterFunc(m.ctx, func() { c.Close() })
	defer closeOnStop()
	if m.cfg.PWS.ExerciseOnly {
		m.serveExerciseCBC(c)
		return
	}
	from := c.RemoteAddr().String()
	m.log.Info("CBC connected", "peer", from)
	buf := make([]byte, 65536)
	for {
		n, info, err := c.ReadMsg(buf)
		if err != nil {
			m.log.Info("CBC disconnected", "peer", from)
			return
		}
		if info.PPID != sbcPPID {
			continue
		}
		p, err := s1ap.Decode(append([]byte(nil), buf[:n]...))
		if err != nil || p.Type != s1ap.Initiating {
			continue
		}
		var rsp *s1ap.PDU
		switch p.Code {
		case sbcWriteReplaceWarning:
			rsp = m.cbcWriteReplace(p, from)
		case sbcStopWarning:
			rsp = m.cbcStop(p)
		case sbcErrorIndication:
			m.log.Warn("SBc-AP error indication from CBC", "peer", from)
		}
		if rsp != nil {
			c.WriteMsg(rsp.Encode(), 0, sbcPPID)
		}
	}
}

func encSBcCause(v uint8) []byte {
	var w aper.Writer
	w.PutConstrained(int64(v), 0, 255)
	return w.Finish()
}

func sbcResponse(code uint8, msgID, serial []byte, cause uint8) *s1ap.PDU {
	return s1ap.New(s1ap.Successful, code, s1ap.Reject).Add(sbcIDMessageIdentifier, s1ap.Reject, msgID).
		Add(sbcIDSerialNumber, s1ap.Reject, serial).Add(sbcIDCause, s1ap.Reject, encSBcCause(cause))
}

// decSBcTAIs decodes List-of-TAIs (SEQUENCE OF SEQUENCE {tai TAI, ...}).
func decSBcTAIs(b []byte) []ident.TAI {
	if b == nil {
		return nil
	}
	r := aper.NewReader(b)
	n, _, err := r.GetSize(1, 65535, false)
	if err != nil {
		return nil
	}
	var out []ident.TAI
	for i := 0; i < n; i++ {
		if _, err := r.GetBit(); err != nil { // item extension
			return out
		}
		t, err := s1ap.GetTAI(r)
		if err != nil {
			return out
		}
		out = append(out, t)
	}
	return out
}

func encSBcTAIList(tais []ident.TAI) []byte {
	var w aper.Writer
	w.PutSize(len(tais), 1, 65535, false)
	for _, t := range tais {
		s1ap.PutTAI(&w, t)
	}
	return w.Finish()
}

func (m *MME) cbcWriteReplace(p *s1ap.PDU, from string) *s1ap.PDU {
	rawID, rawSN := p.Get(sbcIDMessageIdentifier), p.Get(sbcIDSerialNumber)
	id, err1 := s1ap.DecBit16(rawID)
	sn, err2 := s1ap.DecBit16(rawSN)
	repB, nbB := p.Get(sbcIDRepetitionPeriod), p.Get(sbcIDNumberOfBroadcasts)
	if err1 != nil || err2 != nil || repB == nil || nbB == nil {
		return sbcResponse(sbcWriteReplaceWarning, rawID, rawSN, sbcCauseMissingMandatory)
	}
	rep, _ := aper.NewReader(repB).GetConstrained(0, 131071)
	nb, _ := aper.NewReader(nbB).GetConstrained(0, 65535)
	w := &Warning{MessageID: id, SerialNumber: sn, Repetition: uint32(rep), Broadcasts: uint16(nb), Source: "CBC " + from,
		req: s1ap.Warning{Repetition: uint32(rep), Broadcasts: uint16(nb), AreaRaw: p.Get(sbcIDWarningAreaList),
			TAIs: decSBcTAIs(p.Get(sbcIDListOfTAIs)), Concurrent: p.Get(sbcIDConcurrent) != nil}}
	if b := p.Get(sbcIDDataCodingScheme); b != nil {
		if v, _, err := aper.NewReader(b).GetBitString(8, 8, false); err == nil && len(v) == 1 {
			w.req.DCS = v[0]
		}
	}
	if b := p.Get(sbcIDWarningContent); b != nil {
		w.req.Content, _ = aper.NewReader(b).GetOctetString(1, 9600, false)
	}
	if b := p.Get(sbcIDWarningType); b != nil {
		w.req.WarningType, _ = aper.NewReader(b).GetOctetString(2, 2, false)
	}
	for name, cid := range pws.Categories {
		if cid == id {
			w.Category = name
		}
	}
	unknown := m.startWarning(w)
	rsp := sbcResponse(sbcWriteReplaceWarning, rawID, rawSN, sbcCauseAccepted)
	if len(unknown) > 0 {
		rsp.Add(sbcIDUnknownTAList, s1ap.Ignore, encSBcTAIList(unknown))
	}
	return rsp
}

func (m *MME) cbcStop(p *s1ap.PDU) *s1ap.PDU {
	rawID, rawSN := p.Get(sbcIDMessageIdentifier), p.Get(sbcIDSerialNumber)
	id, err1 := s1ap.DecBit16(rawID)
	sn, err2 := s1ap.DecBit16(rawSN)
	if err1 != nil || err2 != nil {
		return sbcResponse(sbcStopWarning, rawID, rawSN, sbcCauseMissingMandatory)
	}
	if err := m.StopWarning(id, sn); err != nil {
		return sbcResponse(sbcStopWarning, rawID, rawSN, sbcCauseNotIdentified)
	}
	return sbcResponse(sbcStopWarning, rawID, rawSN, sbcCauseAccepted)
}
