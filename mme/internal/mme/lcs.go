package mme

// Location services (TS 23.271): a GMLC asks for a UE's location over SLg
// (Provide-Location). The MME pages an idle UE, then asks the E-SMLC over
// SLs (LCS-AP Location-Request) and relays the positioning protocols the
// E-SMLC runs: LPPa with the serving eNodeB (S1AP UE-associated LPPa
// transport) and LPP with the UE (NAS generic transport). Without an
// E-SMLC, or when it fails, the MME answers from the configured location
// of the serving cell. Emergency calls are reported to the GMLC (EPC-LR).

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/lcsap"
	"lodestarnetworks.co.uk/mme/internal/nas"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
	"lodestarnetworks.co.uk/mme/internal/sctp"
)

// GMLC sends Location-Report requests.
type GMLC interface {
	LocationReport(ctx context.Context, r diameter.Report) error
}

// SetGMLC installs the SLg client used for emergency location reports.
func (m *MME) SetGMLC(g GMLC) { m.gmlc = g }

const (
	lcsGuard     = 20 * time.Second
	lcsRoutingID = 0 // the single configured E-SMLC
	lppContainer = 1 // generic message container type: LPP
)

type cellLocation struct {
	ref  ident.ECGI
	mask uint32
	est  lcsap.Estimate
}

type evLocate struct {
	req  *diameter.LocationRequest
	done chan diameter.LocationResult
}

type evLCSAP struct{ pdu *lcsap.PDU }

type lcsSession struct {
	req     *diameter.LocationRequest
	done    chan diameter.LocationResult
	corr    uint32
	smlc    bool
	started time.Time
}

// slsLink is the SCTP association to the E-SMLC.
type slsLink struct {
	m        *MME
	ip       net.IP
	port     int
	mu       sync.Mutex
	conn     *sctp.Conn
	up       atomic.Bool
	sessions sync.Map // correlation ID -> *UE
}

// startLCS loads cell locations and connects to the E-SMLC.
func (m *MME) startLCS() {
	c := m.cfg.LCS
	if !c.Enabled {
		return
	}
	for _, cl := range c.Cells {
		ref, mask, err := config.ParseCellRef(cl.Cell)
		if err != nil {
			continue
		}
		radius := float64(cl.RadiusM)
		if radius <= 0 {
			radius = 1000
		}
		m.cells = append(m.cells, cellLocation{ref: ref, mask: mask,
			est: lcsap.Estimate{Latitude: cl.Latitude, Longitude: cl.Longitude, Uncertainty: lcsap.UncertaintyCode(radius)}})
	}
	if c.ESMLC == "" {
		return
	}
	host, port := c.ESMLC, lcsap.Port
	if h, p, err := net.SplitHostPort(c.ESMLC); err == nil {
		host = h
		port, _ = strconv.Atoi(p)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		m.log.Error("lcs.esmlc must be an IP address", "esmlc", c.ESMLC)
		return
	}
	m.sls = &slsLink{m: m, ip: ip, port: port}
	go m.sls.run(m.ctx)
}

func (l *slsLink) run(ctx context.Context) {
	var local []net.IP
	if ip := net.ParseIP(l.m.cfg.LCS.ESMLCSource); ip != nil {
		local = []net.IP{ip}
	}
	backoff := time.Second
	for ctx.Err() == nil {
		c, err := sctp.Dial(local, l.ip, l.port, sctp.Config{OutStreams: 4, InStreams: 4}, 5*time.Second)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		backoff = time.Second
		l.mu.Lock()
		l.conn = c
		l.mu.Unlock()
		l.up.Store(true)
		l.m.log.Info("SLs association to the E-SMLC up", "addr", net.JoinHostPort(l.ip.String(), strconv.Itoa(l.port)))
		done := make(chan struct{})
		go func() {
			select {
			case <-ctx.Done():
				c.Close()
			case <-done:
			}
		}()
		buf := make([]byte, 65536)
		for {
			n, info, err := c.ReadMsg(buf)
			if err != nil {
				break
			}
			if info.PPID != lcsap.PPID {
				continue
			}
			p, err := lcsap.Decode(append([]byte(nil), buf[:n]...))
			if err != nil {
				l.m.log.Warn("undecodable LCS-AP message", "err", err)
				continue
			}
			l.dispatch(p)
		}
		close(done)
		l.up.Store(false)
		l.mu.Lock()
		l.conn = nil
		l.mu.Unlock()
		c.Close()
		if ctx.Err() == nil {
			l.m.log.Warn("SLs association to the E-SMLC down")
			l.sessions.Range(func(k, v any) bool {
				v.(*UE).post(&evLCSAP{pdu: lcsap.New(lcsap.Unsuccessful, lcsap.ProcLocationService, lcsap.Reject).
					Add(lcsap.IDCorrelationID, lcsap.Reject, lcsap.EncCorrelationID(k.(uint32)))})
				return true
			})
		}
	}
}

func (l *slsLink) dispatch(p *lcsap.PDU) {
	corr, err := lcsap.DecCorrelationID(p.Get(lcsap.IDCorrelationID))
	if err != nil {
		l.m.log.Info("LCS-AP message without correlation ID", "msg", p.Name())
		return
	}
	if v, ok := l.sessions.Load(corr); ok {
		v.(*UE).post(&evLCSAP{pdu: p})
	}
}

func (l *slsLink) send(p *lcsap.PDU) error {
	l.mu.Lock()
	c := l.conn
	l.mu.Unlock()
	if c == nil {
		return fmt.Errorf("SLs association down")
	}
	_, err := c.WriteMsg(p.Encode(), 1, lcsap.PPID)
	return err
}

// cellEstimate looks up the configured location of a cell (an exact cell
// entry wins over an eNodeB entry).
func (m *MME) cellEstimate(c ident.ECGI) (lcsap.Estimate, bool) {
	var best *cellLocation
	for i := range m.cells {
		cl := &m.cells[i]
		if cl.ref.PLMN == c.PLMN && cl.ref.ECI&cl.mask == c.ECI&cl.mask {
			if best == nil || cl.mask > best.mask {
				best = cl
			}
		}
	}
	if best == nil {
		return lcsap.Estimate{}, false
	}
	return best.est, true
}

// handlePLR serves a Provide-Location-Request from a GMLC.
func (m *MME) handlePLR(id *diameter.Identity, req *diameter.Message) *diameter.Message {
	r, err := diameter.ParsePLR(req)
	if err == diameter.ErrLocationDenied {
		return diameter.AnswerFor(id, req, diameter.AppSLg, diameter.ErrorPositioningDenied, true)
	}
	if err != nil {
		return diameter.AnswerFor(id, req, diameter.AppSLg, diameter.MissingAVP, false)
	}
	u := m.ues.byIMSI(r.IMSI)
	if u == nil && r.MSISDN != "" && (!r.RequireESMLC || r.IMSI == "") {
		for _, x := range m.ues.all() {
			if s := x.summary.Load(); s != nil && s.MSISDN == r.MSISDN {
				u = x
				break
			}
		}
	}
	if u == nil {
		return diameter.AnswerFor(id, req, diameter.AppSLg, diameter.ErrorUserUnknown, true)
	}
	if r.RequireESMLC && r.MSISDN != "" {
		s := u.summary.Load()
		if s == nil || s.MSISDN != r.MSISDN {
			return diameter.AnswerFor(id, req, diameter.AppSLg, 5004, false)
		}
	}
	done := make(chan diameter.LocationResult, 1)
	u.post(&evLocate{req: r, done: done})
	select {
	case res := <-done:
		return diameter.AnswerPLR(id, req, res)
	case <-time.After(lcsGuard + 10*time.Second):
		return diameter.AnswerFor(id, req, diameter.AppSLg, diameter.ErrorPositioningFailed, true)
	}
}

// onLocate starts a location request for the UE.
func (u *UE) onLocate(e *evLocate) {
	if u.emm != emmRegistered {
		e.done <- diameter.LocationResult{Code: diameter.ErrorDetachedUser, Experimental: true}
		return
	}
	if u.lcs != nil {
		u.lcsQueue = append(u.lcsQueue, e)
		return
	}
	s := &lcsSession{req: e.req, done: e.done, started: time.Now()}
	u.lcs = s
	guard := lcsGuard
	if e.req.RequireESMLC {
		guard = 25 * time.Second
	} // E-SMLC allows 22 seconds for its GNSS session
	u.startTimer(tLCS, guard)
	u.m.event(u.IMSI, "location-request", "started", fmt.Sprintf("client type %d", e.req.ClientType))
	switch {
	case u.s1 != nil:
		u.startPositioning()
	case e.req.Type == diameter.LocationCurrentOrLastKnown && !e.req.RequireESMLC:
		u.finishLocation(u.cellResult(true), "last known cell")
	case u.inPSM():
		u.finishLocation(diameter.LocationResult{Code: diameter.ErrorUnreachableUser, Experimental: true}, "UE in power saving mode")
	default:
		if u.paging == nil {
			u.startPaging("location request", nil)
		}
	}
}

// startPositioning asks the E-SMLC, or answers from the cell location.
func (u *UE) startPositioning() {
	s := u.lcs
	l := u.m.sls
	if l == nil || !l.up.Load() {
		u.finishLocation(u.cellResult(false), "cell ID (no E-SMLC)")
		return
	}
	s.corr = rand.Uint32() | 1
	l.sessions.Store(s.corr, u)
	client := lcsap.ClientValueAdded
	if s.req.ClientType <= 3 {
		client = int(s.req.ClientType)
	}
	ecgi := lcsap.EncECGI(u.ecgi)
	if s.req.RequireESMLC {
		// The native E-SMLC accepts the seven-octet TS 29.274 ECGI.
		ecgi = diameter.EncodeECGI(u.ecgi)
	}
	p := lcsap.New(lcsap.Initiating, lcsap.ProcLocationService, lcsap.Reject).
		Add(lcsap.IDCorrelationID, lcsap.Reject, lcsap.EncCorrelationID(s.corr)).
		Add(lcsap.IDLocationType, lcsap.Reject, lcsap.EncLocationType(0)).
		Add(lcsap.IDECGI, lcsap.Ignore, ecgi).
		Add(lcsap.IDLCSClientType, lcsap.Reject, lcsap.EncLCSClientType(client)).
		Add(lcsap.IDUEPositioningCap, lcsap.Reject, lcsap.EncUEPositioningCapability(u.capBit(4, 0x08)))
	if !s.req.RequireESMLC {
		p.Add(lcsap.IDIMSI, lcsap.Ignore, lcsap.EncIMSI(u.IMSI))
	}
	if err := l.send(p); err != nil {
		l.sessions.Delete(s.corr)
		u.finishLocation(u.cellResult(false), "cell ID (E-SMLC unreachable)")
		return
	}
	s.smlc = true
}

// onLCSAP handles LCS-AP messages of the UE's location session.
func (u *UE) onLCSAP(e *evLCSAP) {
	s, p := u.lcs, e.pdu
	if s == nil {
		return
	}
	if corr, _ := lcsap.DecCorrelationID(p.Get(lcsap.IDCorrelationID)); corr != s.corr {
		return
	}
	switch {
	case p.Code == lcsap.ProcLocationService && p.Type != lcsap.Initiating:
		if p.Type == lcsap.Unsuccessful && s.req.RequireESMLC {
			u.finishLocation(diameter.LocationResult{Code: diameter.ErrorPositioningFailed, Experimental: true}, "E-SMLC positioning failed")
			return
		}
		est, err := lcsap.DecGeographicalArea(p.Get(lcsap.IDLocationEstimate))
		if p.Get(lcsap.IDLocationEstimate) == nil || err != nil {
			u.finishLocation(u.cellResult(false), "cell ID (E-SMLC positioning failed)")
			return
		}
		fulfilled := true
		if b := p.Get(lcsap.IDAccuracyFulfillment); b != nil {
			fulfilled, _ = lcsap.DecAccuracyFulfillment(b)
		}
		ecgi := u.ecgi
		u.finishLocation(diameter.LocationResult{Code: diameter.Success, Estimate: est.GAD(), Fulfilled: fulfilled,
			AgeMinutes: 0, ECGI: &ecgi, Positioning: p.Get(lcsap.IDPositioningData)}, "E-SMLC")
	case p.Code == lcsap.ProcConnectionOrientedInfo && p.Type == lcsap.Initiating:
		pt, err := lcsap.DecPayloadType(p.Get(lcsap.IDPayloadType))
		if err != nil || (pt != lcsap.PayloadLPP && pt != lcsap.PayloadLPPa) {
			return
		}
		apdu := p.Get(lcsap.IDAPDU)
		if !s.req.RequireESMLC {
			apdu, err = lcsap.DecAPDU(apdu)
		}
		if err != nil || len(apdu) == 0 || u.s1 == nil {
			return
		}
		if pt == lcsap.PayloadLPPa {
			u.s1.enb.send(s1ap.DownlinkUEAssociatedLPPaTransport(u.s1.mmeID, u.s1.enbID, lcsRoutingID, apdu), true, u.s1.mmeID)
			return
		}
		u.sendNAS(nas.NewEMM(nas.DLGenericNASTransport).SetU8(nas.FGenericType, lppContainer).
			Set(nas.FGenericContainer, apdu).Set(nas.FAdditionalInfo, lcsap.EncCorrelationID(s.corr)[:4]))
	}
}

// relayToSMLC forwards an LPPa or LPP message of the session to the E-SMLC.
func (u *UE) relayToSMLC(payload int, apdu []byte) {
	s, l := u.lcs, u.m.sls
	if s == nil || !s.smlc || l == nil || len(apdu) == 0 {
		return
	}
	// The native SLs endpoint carries the LPP message directly in the
	// open type. A second length determinant changes the first LPP octet.
	if !s.req.RequireESMLC {
		apdu = lcsap.EncAPDU(apdu)
	}
	_ = l.send(lcsap.New(lcsap.Initiating, lcsap.ProcConnectionOrientedInfo, lcsap.Ignore).
		Add(lcsap.IDCorrelationID, lcsap.Reject, lcsap.EncCorrelationID(s.corr)).
		Add(lcsap.IDPayloadType, lcsap.Reject, lcsap.EncPayloadType(payload)).
		Add(lcsap.IDAPDU, lcsap.Reject, apdu))
}

// onUplinkLPPa relays an UPLINK UE ASSOCIATED LPPA TRANSPORT.
func (u *UE) onUplinkLPPa(e *evS1) { u.relayToSMLC(lcsap.PayloadLPPa, e.pdu.LPPaPDU()) }

// onUplinkGeneric relays LPP from an UPLINK GENERIC NAS TRANSPORT.
func (u *UE) onUplinkGeneric(e *evNAS) {
	if t, _ := e.msg.U8(nas.FGenericType); t == lppContainer {
		u.relayToSMLC(lcsap.PayloadLPP, e.msg.Get(nas.FGenericContainer))
	}
}

// cellResult answers from the configured location of the serving cell.
func (u *UE) cellResult(lastKnown bool) diameter.LocationResult {
	if u.lcs != nil && u.lcs.req.RequireESMLC {
		return diameter.LocationResult{Code: diameter.ErrorPositioningFailed, Experimental: true}
	}
	ecgi := u.ecgi
	est, ok := u.m.cellEstimate(ecgi)
	if !ok {
		return diameter.LocationResult{Code: diameter.ErrorPositioningFailed, Experimental: true}
	}
	r := diameter.LocationResult{Code: diameter.Success, Estimate: est.GAD(), ECGI: &ecgi, AgeMinutes: 0, Fulfilled: true}
	if s := u.lcs; s != nil && s.req.Horizontal >= 0 && est.Uncertainty > s.req.Horizontal {
		r.Fulfilled = false
	}
	if lastKnown {
		r.AgeMinutes = int(time.Since(u.lastSeen).Minutes())
	}
	return r
}

// finishLocation answers the GMLC and starts the next queued request.
func (u *UE) finishLocation(r diameter.LocationResult, how string) {
	s := u.lcs
	if s == nil {
		return
	}
	u.lcs = nil
	u.stopTimer(tLCS)
	if s.corr != 0 && u.m.sls != nil {
		u.m.sls.sessions.Delete(s.corr)
		if s.smlc && r.Code != diameter.Success {
			_ = u.m.sls.send(lcsap.New(lcsap.Initiating, lcsap.ProcLocationAbort, lcsap.Reject).
				Add(lcsap.IDCorrelationID, lcsap.Reject, lcsap.EncCorrelationID(s.corr)).
				Add(lcsap.IDLCSCause, lcsap.Ignore, lcsap.EncLCSCauseUnspecified()))
		}
	}
	select {
	case s.done <- r:
	default:
	}
	result := "success"
	if r.Code != diameter.Success || r.Experimental {
		result = "failure"
	}
	u.m.met.procs.With("location", result).Inc()
	u.m.event(u.IMSI, "location-request", result, fmt.Sprintf("%s in %d ms", how, time.Since(s.started).Milliseconds()))
	if len(u.lcsQueue) > 0 {
		next := u.lcsQueue[0]
		u.lcsQueue = u.lcsQueue[1:]
		u.onLocate(next)
	}
}

// lcsConnected continues a location request that waited for paging.
func (u *UE) lcsConnected() {
	if u.lcs != nil && !u.lcs.smlc && u.s1 != nil {
		u.startPositioning()
	}
}

func (u *UE) lcsPagingFailed() {
	if u.lcs != nil && !u.lcs.smlc {
		u.finishLocation(diameter.LocationResult{Code: diameter.ErrorUnreachableUser, Experimental: true}, "no paging response")
	}
}

func (u *UE) lcsTimeout() {
	if u.lcs != nil {
		u.finishLocation(u.cellResult(false), "cell ID (positioning timed out)")
	}
}

// reportEmergency tells the GMLC that an emergency call started or ended
// (EPC-LR, TS 23.271 9.1.17).
func (u *UE) reportEmergency(event uint32) {
	m := u.m
	if !m.cfg.LCS.Enabled || !m.cfg.LCS.EmergencyReports || m.gmlc == nil {
		return
	}
	ecgi := u.ecgi
	r := diameter.Report{Event: event, IMSI: u.IMSI, MSISDN: u.MSISDN, IMEI: u.IMEISV, ECGI: &ecgi,
		MMEName: m.res.OriginHost, MMERealm: m.res.OriginRealm}
	if est, ok := m.cellEstimate(ecgi); ok {
		r.Estimate = est.GAD()
	}
	imsi := u.IMSI
	go func() {
		ctx, cancel := context.WithTimeout(m.ctx, 5*time.Second)
		defer cancel()
		if err := m.gmlc.LocationReport(ctx, r); err != nil {
			m.log.Warn("emergency location report failed", "imsi", imsi, "err", err)
		}
	}()
	m.event(u.IMSI, "location-report", "sent", map[uint32]string{diameter.EventEmergencyOrigination: "emergency call origination",
		diameter.EventEmergencyRelease: "emergency call release"}[event])
}
