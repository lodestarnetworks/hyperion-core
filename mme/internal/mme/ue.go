package mme

import (
	"errors"
	"fmt"
	"net"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/nas"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
	"lodestarnetworks.co.uk/mme/internal/sec"
	"lodestarnetworks.co.uk/mme/internal/sgsap"
)

type emmState int

const (
	emmDeregistered emmState = iota
	emmRegistered
)

type ecmState int

const (
	ecmIdle ecmState = iota
	ecmConnected
)

type timerKind int

const (
	tMobileReachable timerKind = iota
	tImplicitDetach
	tPaging
	tPurge
	tTransfer
	tIndirectFwd
	tSMSCP // TC1M: CP-DATA retransmission (SMS in MME)
	tSMSMT // limit for one mobile terminated SMS delivery
	tLCS   // guard for one location request
	nTimers
)

// ---- events ----

type event any

type evNAS struct {
	initial bool
	enb     *ENB
	enbID   uint32
	mmeID   uint32
	pdu     []byte
	tai     ident.TAI
	hasTAI  bool
	ecgi    ident.ECGI
	rrc     uint8
	stmsi   *s1ap.STMSI

	decoded   bool
	msg       *nas.Message
	integrity bool
	count     uint32
	err       error
}

type evS1 struct {
	enb *ENB
	pdu *s1ap.PDU
}

type evS1Lost struct {
	enb   *ENB
	mmeID uint32 // 0 = any association on enb
}

type evS11 struct {
	resumingPDN *PDN // Original PDN while a cause-8 request waits for paging.
	peer        *net.UDPAddr
	msg         *gtpv2.Message
}

type evTimer struct {
	kind timerKind
	gen  uint64
}

type evAdmin struct {
	action string
	done   chan error
}

type evCancelLocation struct{ typ uint32 }

type evGatewayFailure struct {
	peer    net.IP
	restart bool
	pgwOnly bool
}

// evReplaced retires a context superseded by a newer one for the same
// IMSI; keepSessions is set when the newer context took over the sessions.
type evReplaced struct{ keepSessions bool }

// ---- context ----

type s1conn struct {
	enb   *ENB
	enbID uint32
	mmeID uint32
}

// Bearer is an EPS bearer.
type Bearer struct {
	EBI        uint8
	QoS        gtpv2.BearerQoS
	SGWU       gtpv2.FTEID
	ENBU       *gtpv2.FTEID
	PGWU       gtpv2.FTEID
	TFT        []byte
	ChargingID uint32
	S11U       *gtpv2.FTEID // SGW S11-U endpoint (control plane CIoT)
}

// PDN is a PDN connection.
type PDN struct {
	IMSIPv6Allowed bool `json:"ims_ipv6_allowed,omitempty"` // Eligibility at creation, retained for the life of the PDN.
	APN            string
	EBI            uint8
	Type           uint8
	IPv4           net.IP
	IPv6           net.IP
	Prefix         uint8
	AMBRUL         uint32
	AMBRDL         uint32
	PGWC           gtpv2.FTEID
	PCO            []byte
	Bearers        map[uint8]*Bearer
	Emergency      bool
	Created        time.Time
	SCEF           *diameter.SCEFDest // non-IP data through an SCEF (T6a) instead of an SGW
	pgwAddr        net.IP
}

type tunnel struct {
	sgw    *net.UDPAddr
	name   string
	local  uint32
	remote uint32
}

type pagingState struct {
	attempt int
	reason  string
	since   time.Time
	ddn     *evS11
	cs      bool // CS domain paging (mobile terminating CS fallback)
}

// UE is one UE context. All fields are owned by the context's actor
// goroutine; other goroutines read the published Summary.
type UE struct {
	m *MME

	mu       sync.Mutex
	q        []event
	running  bool
	signal   chan struct{}
	deferred []event

	IMSI      string
	IMEISV    string
	equipment string // EIR status of the IMEI
	MSISDN    string
	guti      ident.GUTI
	hasGUTI   bool
	op        *operator

	emm     emmState
	ecm     ecmState
	s1      *s1conn
	tai     ident.TAI
	ecgi    ident.ECGI
	taiList []ident.TAI

	ueNetCap []byte
	msNetCap []byte
	nrSecCap []byte // UE additional security capability (5G algorithms)
	drx      []byte
	radioCap []byte

	sec    *nas.SecurityContext
	newSec *nas.SecurityContext
	kenb   []byte
	nh     []byte
	ncc    uint8
	ksi    uint8

	sub     *diameter.Subscription
	hssDest diameter.Destination

	s11  *tunnel
	pdns []*PDN

	s10         *s10state   // S10/N26 peer during or after a context transfer
	needULR     bool        // registration moved here: UPDATE LOCATION pending
	announceS11 bool        // next Modify Bearer carries our S11 F-TEID (MME change)
	indirectFwd bool        // indirect data forwarding tunnels exist at the SGW
	sgs         *sgsState   // SGs association with an MSC/VLR
	csfb        bool        // next INITIAL CONTEXT SETUP carries the CS fallback indicator
	sms         *smsState   // SMS in MME transactions
	psSuspended bool        // bearers suspended at the SGW for CS fallback to GERAN
	lcs         *lcsSession // location request in progress
	lcsQueue    []*evLocate // location requests waiting for it
	smsReg      bool        // registered for SMS in MME ("SMS only" accepted)

	t3324           []byte                // negotiated active timer (PSM)
	t3412ext        []byte                // negotiated extended periodic TAU timer
	edrx            []byte                // negotiated eDRX parameters
	cpCIoT          bool                  // data over NAS (control plane CIoT optimisation)
	upCIoT          bool                  // user plane CIoT optimisation: the eNodeB may suspend and resume
	suspended       *s1conn               // S1 association kept while the UE is suspended
	suspendedFTEIDs map[uint8]gtpv2.FTEID // eNodeB S1-U endpoints kept for the resume
	noPDN           bool                  // registered without a PDN connection
	idleSince       time.Time             // when the UE last went idle
	dlBuffer        [][]byte              // control plane data waiting for the UE
	niddQueue       []*niddPending        // SCEF data waiting for the UE
	s11u            uint32                // our S11-U TEID

	timers   [nTimers]*time.Timer
	timerGen [nTimers]uint64

	paging      *pagingState
	waitingConn []*evS11
	attachedAt  time.Time
	lastSeen    time.Time
	procedure   string

	namedBy *operator // operator whose network name was last sent in EMM INFORMATION

	summary atomic.Pointer[UESummary]
	repHash uint64 // hash of the context last replicated to the hot standby
}

// ---- store ----

type store struct {
	mu    sync.RWMutex
	set   map[*UE]struct{}
	mme   map[uint32]*UE
	owner map[uint32]*ENB // the eNodeB each MME-UE-S1AP-ID was allocated for
	imsi  map[string]*UE
	mtmsi map[uint32]*UE
	teid  map[uint32]*UE
	cp    map[uint32]*UE // S11-U TEIDs
}

func newStore() *store {
	return &store{set: map[*UE]struct{}{}, mme: map[uint32]*UE{}, owner: map[uint32]*ENB{}, imsi: map[string]*UE{},
		mtmsi: map[uint32]*UE{}, teid: map[uint32]*UE{}, cp: map[uint32]*UE{}}
}

func (s *store) create(m *MME) *UE {
	u := &UE{m: m, signal: make(chan struct{}, 1), ksi: 6}
	s.mu.Lock()
	s.set[u] = struct{}{}
	s.mu.Unlock()
	return u
}

func (s *store) byMME(id uint32) *UE {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.mme[id]
}

func (s *store) byIMSI(imsi string) *UE {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.imsi[imsi]
}

func (s *store) byMTMSI(t uint32) *UE {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.mtmsi[t]
}

func (s *store) byS11TEID(t uint32) *UE {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.teid[t]
}

// bindMME maps an MME-UE-S1AP-ID to u, for messages from the eNodeB enb.
func (s *store) bindMME(id uint32, u *UE, enb *ENB) {
	s.mu.Lock()
	s.mme[id] = u
	s.owner[id] = enb
	s.mu.Unlock()
}

func (s *store) unbindMME(id uint32, u *UE) {
	s.mu.Lock()
	if s.mme[id] == u {
		delete(s.mme, id)
		delete(s.owner, id)
	}
	s.mu.Unlock()
}

// byMMEFrom returns the UE an eNodeB's UE-associated message is for. A UE
// whose S1 connection belongs to a different eNodeB is not returned, and
// foreign says so: one eNodeB must not act on another's UEs, whether by
// mistake or to redirect a UE's traffic with a forged setup response.
func (s *store) byMMEFrom(id uint32, enb *ENB) (u *UE, foreign bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u = s.mme[id]
	if u != nil && s.owner[id] != enb {
		return nil, true
	}
	return u, false
}

// setIMSI indexes u by imsi and returns a previous context for the same
// IMSI (which the caller must retire).
func (s *store) setIMSI(u *UE, imsi string) *UE {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.imsi[imsi]
	if old == u {
		old = nil
	}
	s.imsi[imsi] = u
	return old
}

func (s *store) setMTMSI(u *UE, oldT, newT uint32, hadOld bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if x, ok := s.mtmsi[newT]; ok && x != u {
		return false
	}
	if hadOld && s.mtmsi[oldT] == u {
		delete(s.mtmsi, oldT)
	}
	s.mtmsi[newT] = u
	return true
}

func (s *store) setTEID(u *UE, t uint32) {
	s.mu.Lock()
	s.teid[t] = u
	s.mu.Unlock()
}

func (s *store) remove(u *UE) {
	if u.repHash != 0 && u.m.ha != nil {
		u.m.ha.send(haMsg{T: "del", IMSI: u.IMSI})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.set, u)
	for k, v := range s.mme {
		if v == u {
			delete(s.mme, k)
		}
	}
	if u.IMSI != "" && s.imsi[u.IMSI] == u {
		delete(s.imsi, u.IMSI)
	}
	if u.hasGUTI && s.mtmsi[u.guti.MTMSI] == u {
		delete(s.mtmsi, u.guti.MTMSI)
	}
	if u.s11 != nil && s.teid[u.s11.local] == u {
		delete(s.teid, u.s11.local)
	}
	if u.s10 != nil && s.teid[u.s10.local] == u {
		delete(s.teid, u.s10.local)
	}
	if u.s11u != 0 && s.cp[u.s11u] == u {
		delete(s.cp, u.s11u)
	}
}

func (s *store) byCPTEID(t uint32) *UE {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cp[t]
}

func (s *store) setCPTEID(u *UE, t uint32) {
	s.mu.Lock()
	s.cp[t] = u
	s.mu.Unlock()
}

func (s *store) all() []*UE {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*UE, 0, len(s.set))
	for u := range s.set {
		out = append(out, u)
	}
	return out
}

func (s *store) count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.imsi)
}

func (s *store) sessionsByGateway() map[string]int {
	out := map[string]int{}
	for _, u := range s.all() {
		sum := u.Summary()
		if sum == nil {
			continue
		}
		for _, p := range sum.PDNs {
			out[p.SGW]++
			if p.PGW != p.SGW {
				out[p.PGW]++
			}
		}
	}
	return out
}

// ---- actor ----

func (u *UE) post(ev event) {
	u.mu.Lock()
	u.q = append(u.q, ev)
	start := !u.running
	if start {
		u.running = true
	}
	u.mu.Unlock()
	if start {
		go u.loop()
		return
	}
	select {
	case u.signal <- struct{}{}:
	default:
	}
}

func (u *UE) pop() (event, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.q) == 0 {
		return nil, false
	}
	ev := u.q[0]
	u.q = u.q[1:]
	return ev, true
}

func (u *UE) pushFront(evs ...event) {
	u.mu.Lock()
	u.q = append(append([]event{}, evs...), u.q...)
	u.mu.Unlock()
}

func (u *UE) loop() {
	for {
		u.mu.Lock()
		if len(u.q) == 0 {
			u.running = false
			u.mu.Unlock()
			return
		}
		ev := u.q[0]
		u.q = u.q[1:]
		u.mu.Unlock()
		u.safeHandle(ev)
		if len(u.deferred) > 0 {
			u.pushFront(u.deferred...)
			u.deferred = nil
		}
		u.procedure = ""
		if u.IMSI == "" && u.s1 == nil {
			u.cancelTimers()
			u.m.ues.remove(u)
		}
		u.publish()
		u.replicate(false)
	}
}

func (u *UE) safeHandle(ev event) {
	defer func() {
		if r := recover(); r != nil {
			u.m.log.Error("panic in UE procedure; context kept", "imsi", u.IMSI, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
		}
	}()
	u.handle(ev)
}

var (
	errTimeout = errors.New("timeout")
	errAbort   = errors.New("aborted by a conflicting event")
	errNoS1    = errors.New("no S1 connection")
)

func (u *UE) next(d time.Duration) (event, error) {
	deadline := time.Now().Add(d)
	for {
		if ev, ok := u.pop(); ok {
			return ev, nil
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return nil, errTimeout
		}
		t := time.NewTimer(rem)
		select {
		case <-u.signal:
			t.Stop()
		case <-t.C:
			return nil, errTimeout
		}
	}
}

type evClass int

const (
	clsDefer evClass = iota
	clsBackground
	clsAbort
)

// await waits for an event accepted by match, handling unrelated events in
// the background, deferring others until the procedure ends and aborting on
// conflicting ones (which are re-queued first).
func (u *UE) await(d time.Duration, match func(event) bool) (event, error) {
	deadline := time.Now().Add(d)
	for {
		ev, err := u.next(time.Until(deadline))
		if err != nil {
			return nil, err
		}
		if match(ev) {
			return ev, nil
		}
		switch u.classify(ev) {
		case clsBackground:
			u.background(ev)
		case clsAbort:
			u.pushFront(ev)
			return nil, errAbort
		default:
			u.deferred = append(u.deferred, ev)
		}
	}
}

func (u *UE) classify(ev event) evClass {
	switch e := ev.(type) {
	case *evNAS:
		if e.initial {
			return clsAbort
		}
		u.decode(e)
		if e.msg == nil {
			return clsBackground
		}
		switch e.msg.Type {
		case nas.DetachRequest, nas.AttachRequest, nas.TAURequest:
			return clsAbort
		case nas.EMMStatus, nas.ESMStatus:
			return clsBackground
		}
	case *evS1:
		switch e.pdu.Code {
		case s1ap.ProcUEContextReleaseRequest:
			return clsAbort
		case s1ap.ProcUECapabilityInfoIndication, s1ap.ProcNASNonDeliveryIndication, s1ap.ProcUEContextRelease,
			s1ap.ProcLocationReport, s1ap.ProcErrorIndication:
			return clsBackground
		}
	case *evS1Lost:
		if u.s1 != nil && e.enb == u.s1.enb && (e.mmeID == 0 || e.mmeID == u.s1.mmeID) {
			return clsAbort
		}
		return clsBackground
	case *evAdmin, *evCancelLocation, *evGatewayFailure, *evReplaced, *evRelocation:
		return clsAbort
	case *evTimer, *evSGsReset, *evCPData:
		return clsBackground
	case *evSGs:
		if e.msg.Type != sgsap.LocationUpdateAccept && e.msg.Type != sgsap.LocationUpdateReject {
			return clsBackground
		}
	case *evS11:
		switch e.msg.Type {
		case gtpv2.DownlinkDataNotification, gtpv2.IdentificationRequest:
			return clsBackground
		case gtpv2.ContextRequest:
			return clsAbort
		}
	}
	return clsDefer
}

func (u *UE) background(ev event) {
	switch e := ev.(type) {
	case *evNAS:
		if e.msg != nil {
			u.m.log.Info("NAS status from UE", "imsi", u.IMSI, "msg", e.msg.Name(), "cause", e.msg.Get(nas.FEMMCause))
		} else {
			u.m.log.Warn("undecodable uplink NAS dropped", "imsi", u.IMSI, "err", e.err)
		}
	case *evS1:
		u.onS1Background(e)
	case *evS1Lost:
	case *evTimer:
		u.onTimer(e)
	case *evS11:
		u.onS11(e)
	case *evSGs:
		u.onSGs(e)
	case *evSGsReset:
		u.handle(e)
	case *evCPData:
		u.onCPData(e)
	}
}

// ---- timers ----

func (u *UE) startTimer(k timerKind, d time.Duration) {
	u.timerGen[k]++
	gen := u.timerGen[k]
	if u.timers[k] != nil {
		u.timers[k].Stop()
	}
	u.timers[k] = time.AfterFunc(d, func() { u.post(&evTimer{kind: k, gen: gen}) })
}

func (u *UE) stopTimer(k timerKind) {
	u.timerGen[k]++
	if u.timers[k] != nil {
		u.timers[k].Stop()
		u.timers[k] = nil
	}
}

func (u *UE) cancelTimers() {
	for k := timerKind(0); k < nTimers; k++ {
		u.stopTimer(k)
	}
}

// ---- S1 helpers ----

func (u *UE) sendS1(p *s1ap.PDU) error {
	if u.s1 == nil {
		return errNoS1
	}
	return u.s1.enb.send(p, true, u.s1.mmeID)
}

// bindS1 attaches a new S1 association, releasing any previous one.
func (u *UE) bindS1(e *evNAS) {
	if u.s1 != nil && u.s1.mmeID != e.mmeID {
		old := u.s1
		u.m.ues.unbindMME(old.mmeID, u)
		enb := old.enbID
		old.enb.send(s1ap.UEContextReleaseCommand(old.mmeID, &enb, s1ap.Cause{Group: s1ap.CauseNAS, Value: s1ap.NASNormalRelease}), true, old.mmeID)
		old.enb.ues.Add(-1)
	}
	if u.s1 == nil || u.s1.mmeID != e.mmeID {
		e.enb.ues.Add(1)
	}
	u.s1 = &s1conn{enb: e.enb, enbID: e.enbID, mmeID: e.mmeID}
	u.ecm = ecmConnected
	if e.hasTAI {
		u.tai = e.tai
		u.ecgi = e.ecgi
	}
	u.lastSeen = time.Now()
	u.stopTimer(tMobileReachable)
	u.stopTimer(tImplicitDetach)
}

// releaseS1 commands the eNB to release the UE and moves to ECM-IDLE.
func (u *UE) releaseS1(c s1ap.Cause) {
	if u.s1 == nil {
		return
	}
	s := u.s1
	enb := s.enbID
	s.enb.send(s1ap.UEContextReleaseCommand(s.mmeID, &enb, c), true, s.mmeID)
	u.dropS1()
}

// dropS1 forgets the S1 association without signalling.
func (u *UE) dropS1() {
	if u.s1 == nil {
		return
	}
	u.m.ues.unbindMME(u.s1.mmeID, u)
	u.s1.enb.ues.Add(-1)
	u.s1 = nil
	u.ecm = ecmIdle
	u.idleSince = time.Now()
	for _, p := range u.pdns {
		for _, b := range p.Bearers {
			b.ENBU = nil
		}
	}
	if u.emm == emmRegistered {
		u.startTimer(tMobileReachable, u.periodicTAU()+4*time.Minute)
	}
}

// ---- NAS helpers ----

func (u *UE) decode(e *evNAS) {
	if e.decoded {
		return
	}
	e.decoded = true
	pdu := e.pdu
	sht := nas.SecurityHeaderType(pdu)
	var plain []byte
	switch {
	case len(pdu) > 0 && pdu[0]&0x0f == nas.PDESM:
		plain = pdu
	case sht == nas.SHTServiceRequest:
		e.msg, e.err = nas.Decode(pdu, false)
		return
	case sht == nas.SHTPlain:
		plain = pdu
	case sht == nas.SHTIntegrityNew || sht == nas.SHTIntegrityCipheredNew:
		ctx := u.newSec
		if ctx == nil {
			ctx = u.sec
		}
		if ctx == nil {
			e.err = nas.ErrMAC
			return
		}
		p, _, cnt, err := ctx.Open(pdu, sec.Uplink)
		if err != nil {
			e.err = err
			if sht == nas.SHTIntegrityNew {
				plain = nas.UnverifiedPlain(pdu)
			}
			break
		}
		plain, e.integrity, e.count = p, true, cnt
	default:
		if u.sec != nil && u.sec.Active {
			if p, _, cnt, err := u.sec.Open(pdu, sec.Uplink); err == nil {
				plain, e.integrity, e.count = p, true, cnt
				break
			} else {
				e.err = err
			}
		}
		if plain == nil && sht == nas.SHTIntegrity {
			plain = nas.UnverifiedPlain(pdu)
		}
	}
	if plain == nil {
		if e.err == nil {
			e.err = errors.New("cannot decipher NAS message")
		}
		return
	}
	msg, err := nas.Decode(plain, false)
	if err != nil && msg == nil {
		e.err = err
		return
	}
	e.msg = msg
	u.m.met.nas.With("rx", msg.Name()).Inc()
}

func (u *UE) seal(m *nas.Message) ([]byte, error) {
	plain, err := m.Encode(true)
	if err != nil {
		return nil, err
	}
	u.m.met.nas.With("tx", m.Name()).Inc()
	if u.sec != nil && u.sec.Active {
		return u.sec.Seal(plain, nas.SHTIntegrityCiphered, sec.Downlink)
	}
	return plain, nil
}

func (u *UE) sendNAS(m *nas.Message) error {
	if u.s1 == nil {
		return errNoS1
	}
	pdu, err := u.seal(m)
	if err != nil {
		return err
	}
	return u.sendS1(s1ap.DownlinkNASTransport(u.s1.mmeID, u.s1.enbID, pdu))
}

func (u *UE) matchNAS(types ...uint8) func(event) bool {
	return func(ev event) bool {
		e, ok := ev.(*evNAS)
		if !ok || e.initial || u.s1 == nil || e.mmeID != u.s1.mmeID {
			return false
		}
		u.decode(e)
		if e.msg == nil {
			return false
		}
		for _, t := range types {
			if e.msg.Type == t {
				return true
			}
		}
		return false
	}
}

func (u *UE) awaitNAS(d time.Duration, types ...uint8) (*evNAS, error) {
	ev, err := u.await(d, u.matchNAS(types...))
	if err != nil {
		return nil, err
	}
	e := ev.(*evNAS)
	if e.hasTAI {
		u.tai, u.ecgi = e.tai, e.ecgi
	}
	return e, nil
}

// transact sends m and waits for a reply, retransmitting on timer expiry.
func (u *UE) transact(m *nas.Message, timer time.Duration, retries int, types ...uint8) (*evNAS, error) {
	for i := 0; i <= retries; i++ {
		if err := u.sendNAS(m); err != nil {
			return nil, err
		}
		e, err := u.awaitNAS(timer, types...)
		if err == errTimeout {
			continue
		}
		return e, err
	}
	return nil, errTimeout
}

func (u *UE) matchS1(typ s1ap.PDUType, codes ...uint8) func(event) bool {
	return func(ev event) bool {
		e, ok := ev.(*evS1)
		if !ok || e.pdu.Type != typ || u.s1 == nil {
			return false
		}
		if id, _ := e.pdu.MMEUEID(); id != u.s1.mmeID {
			return false
		}
		for _, c := range codes {
			if e.pdu.Code == c {
				return true
			}
		}
		return false
	}
}

func sec2(n int) time.Duration { return time.Duration(n) * time.Second }

// ---- summary ----

// BearerSummary describes a bearer for the UI.
type BearerSummary struct {
	EBI     uint8  `json:"ebi"`
	QCI     uint8  `json:"qci"`
	GBRUL   uint64 `json:"gbr_ul_kbps,omitempty"`
	GBRDL   uint64 `json:"gbr_dl_kbps,omitempty"`
	ENBTEID uint32 `json:"enb_teid,omitempty"`
	SGWTEID uint32 `json:"sgw_teid"`
}

// PDNSummary describes a PDN connection for the UI.
type PDNSummary struct {
	APN     string          `json:"apn"`
	Type    string          `json:"type"`
	IPv4    string          `json:"ipv4,omitempty"`
	IPv6    string          `json:"ipv6,omitempty"`
	EBI     uint8           `json:"ebi"`
	SGW     string          `json:"sgw"`
	PGW     string          `json:"pgw"`
	AMBRUL  uint32          `json:"ambr_ul_kbps"`
	AMBRDL  uint32          `json:"ambr_dl_kbps"`
	Bearers []BearerSummary `json:"bearers"`
}

// UESummary is the published, immutable view of a UE context.
type UESummary struct {
	retainedAfterDetach bool         // private handoff classification from the UE actor
	IMSI                string       `json:"imsi"`
	IMEISV              string       `json:"imeisv,omitempty"`
	MSISDN              string       `json:"msisdn,omitempty"`
	GUTI                string       `json:"guti,omitempty"`
	Operator            string       `json:"operator,omitempty"`
	EMM                 string       `json:"emm"`
	ECM                 string       `json:"ecm"`
	ENB                 string       `json:"enb,omitempty"`
	ENBUEID             uint32       `json:"enb_ue_id,omitempty"`
	MMEUEID             uint32       `json:"mme_ue_id,omitempty"`
	TAI                 string       `json:"tai,omitempty"`
	ECGI                string       `json:"ecgi,omitempty"`
	Security            string       `json:"security,omitempty"`
	Procedure           string       `json:"procedure,omitempty"`
	Paging              bool         `json:"paging"`
	PDNs                []PDNSummary `json:"pdns"`
	HandedTo            string       `json:"handed_over_to,omitempty"`
	Features            []string     `json:"features,omitempty"`
	Equipment           string       `json:"equipment,omitempty"`
	AttachedAt          time.Time    `json:"attached_at"`
	LastSeen            time.Time    `json:"last_seen"`
}

// Summary returns the last published snapshot (nil before the first event).
func (u *UE) Summary() *UESummary { return u.summary.Load() }

func pdnTypeName(t uint8) string {
	switch t {
	case gtpv2.PDNIPv4:
		return "IPv4"
	case gtpv2.PDNIPv6:
		return "IPv6"
	case gtpv2.PDNIPv4v6:
		return "IPv4v6"
	}
	return "?"
}

// retainedContext reports records whose detach finished and whose purge timer
// is still pending. Compute this inside the actor, along with its public snapshot.
func (u *UE) retainedContext() bool {
	if u.emm != emmDeregistered || u.timers[tPurge] == nil || u.s1 != nil || u.suspended != nil ||
		u.procedure != "" || u.s11 != nil || len(u.pdns) != 0 || u.s10 != nil ||
		u.indirectFwd || u.s11u != 0 || u.paging != nil || len(u.waitingConn) != 0 ||
		u.lcs != nil || len(u.lcsQueue) != 0 || len(u.niddQueue) != 0 || len(u.dlBuffer) != 0 ||
		u.smsReg || (u.sgs != nil && u.sgs.associated) {
		return false
	}
	return u.sms == nil || (len(u.sms.replies) == 0 && len(u.sms.busy) == 0 &&
		u.sms.mt == nil && len(u.sms.queue) == 0 && u.sms.centreAlert == nil)
}

func (u *UE) publish() {
	if u.IMSI == "" {
		return
	}
	s := &UESummary{retainedAfterDetach: u.retainedContext(), IMSI: u.IMSI, IMEISV: u.IMEISV, MSISDN: u.MSISDN, Operator: u.op.name(),
		EMM: "DEREGISTERED", ECM: "IDLE", Procedure: u.procedure, Paging: u.paging != nil,
		AttachedAt: u.attachedAt, LastSeen: u.lastSeen, Equipment: u.equipment}
	if u.hasGUTI {
		s.GUTI = u.guti.String()
	}
	if u.emm == emmRegistered {
		s.EMM = "REGISTERED"
	}
	s.Features = u.features()
	if u.transferred() {
		s.EMM = "HANDED-OVER"
		s.HandedTo = fmt.Sprintf("%s (%s)", u.s10.peer.name(), kindLabel(u.s10.peer))
	}
	if u.s1 != nil {
		s.ECM = "CONNECTED"
		s.ENB = u.s1.enb.label()
		s.ENBUEID, s.MMEUEID = u.s1.enbID, u.s1.mmeID
	}
	if u.tai.TAC != 0 || u.tai.PLMN != (ident.PLMN{}) {
		s.TAI, s.ECGI = u.tai.String(), u.ecgi.String()
	}
	if u.sec != nil && u.sec.Active {
		s.Security = fmt.Sprintf("EIA%d/EEA%d KSI %d", u.sec.IntAlg, u.sec.EncAlg, u.sec.KSI)
	}
	for _, p := range u.pdns {
		ps := PDNSummary{APN: p.APN, Type: pdnTypeName(p.Type), EBI: p.EBI, AMBRUL: p.AMBRUL, AMBRDL: p.AMBRDL}
		if p.IPv4 != nil {
			ps.IPv4 = p.IPv4.String()
		}
		if p.IPv6 != nil {
			ps.IPv6 = p.IPv6.String()
		}
		if u.s11 != nil {
			ps.SGW = u.s11.sgw.IP.String()
		}
		if p.pgwAddr != nil {
			ps.PGW = p.pgwAddr.String()
		}
		for _, b := range sortedBearers(p) {
			bs := BearerSummary{EBI: b.EBI, QCI: b.QoS.QCI, GBRUL: b.QoS.GBRUL, GBRDL: b.QoS.GBRDL, SGWTEID: b.SGWU.TEID}
			if b.ENBU != nil {
				bs.ENBTEID = b.ENBU.TEID
			}
			ps.Bearers = append(ps.Bearers, bs)
		}
		s.PDNs = append(s.PDNs, ps)
	}
	u.summary.Store(s)
}

func sortedBearers(p *PDN) []*Bearer {
	var out []*Bearer
	for ebi := uint8(5); ebi <= 15; ebi++ {
		if b, ok := p.Bearers[ebi]; ok {
			out = append(out, b)
		}
	}
	return out
}

func (u *UE) usesGateway(ip net.IP) bool {
	s := u.Summary()
	if s == nil {
		return false
	}
	for _, p := range s.PDNs {
		if p.SGW == ip.String() || p.PGW == ip.String() {
			return true
		}
	}
	return false
}

func (u *UE) allBearers() []*Bearer {
	var out []*Bearer
	for _, p := range u.pdns {
		out = append(out, sortedBearers(p)...)
	}
	return out
}

func (u *UE) bearer(ebi uint8) (*PDN, *Bearer) {
	for _, p := range u.pdns {
		if b, ok := p.Bearers[ebi]; ok {
			return p, b
		}
	}
	return nil, nil
}

func (u *UE) pdnByEBI(ebi uint8) *PDN {
	for _, p := range u.pdns {
		if p.EBI == ebi {
			return p
		}
	}
	return nil
}

func (u *UE) freeEBI() uint8 {
	for ebi := uint8(5); ebi <= 15; ebi++ {
		if p, _ := u.bearer(ebi); p == nil {
			return ebi
		}
	}
	return 0
}

// features lists notable capabilities and negotiated features for the UI.
func (u *UE) features() []string {
	var f []string
	add := func(ok bool, name string) {
		if ok {
			f = append(f, name)
		}
	}
	add(u.dcnrCapable() && len(u.nrSecCap) > 0, "5G NSA (EN-DC)")
	add(u.n1Capable(), "5G SA capable")
	add(u.sgs != nil && u.sgs.associated, "CS/SMS via SGs")
	add(u.cpCIoT, "data over NAS")
	add(u.noPDN, "no PDN")
	add(len(u.t3324) == 1, "PSM")
	add(len(u.edrx) == 1, "eDRX")
	return f
}
