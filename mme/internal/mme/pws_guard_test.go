package mme

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/metrics"
	"lodestarnetworks.co.uk/mme/internal/pws/sbcap"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
	"lodestarnetworks.co.uk/mme/internal/sctp"
)

// Synthetic Exercise fixtures use the VectorCore CBC wire format with test
// PLMN 001/01 and TAC 1337.
const exerciseWrite = "000000809d00000a00050002111d000b00028001000e000800000000f1100539000f40092000000000f1100539000a0002001e000700020001000340010f00104056005301410000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100140001000018400100"
const exerciseStop = "0001001c00000300050002111d000b00028001000f40092000000000f1100539"

func exerciseMME(t *testing.T) *MME {
	t.Helper()
	cfg := config.Default()
	cfg.Operators = []config.Operator{{MCC: "001", MNC: "01", TACs: []string{"1337"}}}
	cfg.PWS = config.PWS{SBcEnabled: true, SBcAddress: "127.0.0.2", SBcAllowedPeers: []string{"127.0.0.1"}, ExerciseOnly: true}
	m, err := New(cfg, &config.Resolved{S1IPs: []net.IP{net.ParseIP("127.0.0.7")}}, metrics.NewRegistry(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	m.ctx, m.stop = context.WithCancel(context.Background())
	t.Cleanup(m.stop)
	return m
}
func fixture(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func TestExerciseWarningControls(t *testing.T) {
	m := exerciseMME(t)
	if !m.cbcPeerAllowed(net.ParseIP("127.0.0.1")) || m.cbcPeerAllowed(net.ParseIP("127.0.0.3")) {
		t.Fatal("CBC peer selection")
	}
	if _, err := m.SendWarning(WarningRequest{Category: "exercise", TACs: []string{"1337"}}); err == nil {
		t.Fatal("web-originated exercise accepted")
	}
	if err := m.StopWarning(0x111d, 0x8001); err == nil {
		t.Fatal("web cancellation accepted")
	}
	for _, input := range []string{exerciseWrite, exerciseStop} {
		d := sbcap.DecideInbound(fixture(t, input))
		if !d.Continue {
			t.Fatalf("CBC fixture not decoded: %+v", d)
		}
		areas, p, err := m.exerciseS1Request(d.Procedure, d.Request)
		if err != nil || areas == nil || len(areas.tais) != 1 || areas.tais[0].TAC != 1337 {
			t.Fatalf("CBC targets: %v %v", areas, err)
		}
		if !bytes.Equal(p.Get(s1ap.IDWarningAreaList), s1ap.EncWarningAreaTAIs(areas.tais)) {
			t.Fatal("S1AP scope mismatch")
		}
		for _, modify := range []func(*sbcap.WarningRequest){
			func(r *sbcap.WarningRequest) { r.MessageIdentifier = [2]byte{0x11, 0x12} },
			func(r *sbcap.WarningRequest) { r.WarningAreaList = nil },
			func(r *sbcap.WarningRequest) { r.TAIList = []byte{0xf0} },
			func(r *sbcap.WarningRequest) {
				r.WarningAreaList = append([]byte(nil), r.WarningAreaList...)
				r.WarningAreaList[0] = 0
			},
			func(r *sbcap.WarningRequest) { r.WarningAreaList = []byte{0x20, 0, 0} },
			func(r *sbcap.WarningRequest) { r.StopAll = true },
		} {
			req := *d.Request
			modify(&req)
			if _, _, err := m.exerciseS1Request(d.Procedure, &req); err == nil {
				t.Fatal("invalid scope/category accepted")
			}
		}
	}
}
func testSCTPListener(t *testing.T, addr string) *sctp.Listener {
	t.Helper()
	l, err := sctp.Listen([]net.IP{net.ParseIP(addr)}, 0, sctp.Config{OutStreams: 2, InStreams: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}
func testSCTPDial(t *testing.T, src, dst string, port int) *sctp.Conn {
	t.Helper()
	c, err := sctp.Dial([]net.IP{net.ParseIP(src)}, net.ParseIP(dst), port, sctp.Config{OutStreams: 2, InStreams: 2}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}
func receivePDU(t *testing.T, c *sctp.Conn, ppid uint32) *s1ap.PDU {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	b := make([]byte, 4096)
	n, info, err := c.ReadMsg(b)
	if err != nil || info.PPID != ppid {
		t.Fatalf("transport %v, PPID %v", err, info.PPID)
	}
	p, err := s1ap.Decode(b[:n])
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func TestExerciseCBCTransportAndConfirmations(t *testing.T) {
	m := exerciseMME(t)
	probe := testSCTPListener(t, "127.0.0.2")
	port := probe.Addr().(*sctp.Addr).Port
	probe.Close()
	m.cfg.PWS.SBcPort = port
	if err := m.startSBc(); err != nil {
		t.Fatal(err)
	}
	if c, err := sctp.Dial(nil, net.ParseIP("127.0.0.7"), port, sctp.Config{}, 150*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("listener also bound S1 address")
	}
	peer := testSCTPDial(t, "127.0.0.1", "127.0.0.2", port)
	write := fixture(t, exerciseWrite)
	bad := testSCTPDial(t, "127.0.0.3", "127.0.0.2", port)
	bad.WriteMsg(write, 0, sbcPPID)
	bad.SetReadDeadline(time.Now().Add(350 * time.Millisecond))
	if _, _, err := bad.ReadMsg(make([]byte, 1024)); err == nil {
		t.Fatal("unauthorised source received a reply")
	}

	// This valid Exercise has no eNodeB to reach yet. A mismatched PPID is
	// dropped; a valid PPID produces exactly one no-target response.
	if _, err := peer.WriteMsg(write, 0, 0); err != nil {
		t.Fatal(err)
	}
	peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, _, err := peer.ReadMsg(make([]byte, 2048)); err == nil {
		t.Fatal("accepted PPID zero")
	}
	if _, err := peer.WriteMsg(write, 0, sbcPPID); err != nil {
		t.Fatal(err)
	}
	rsp := receivePDU(t, peer, sbcPPID)
	if !bytes.Equal(rsp.Get(sbcIDCause), []byte{4}) {
		t.Fatalf("no-target cause %x", rsp.Get(sbcIDCause))
	}
	enbLn := testSCTPListener(t, "127.0.0.4")
	enbSide := testSCTPDial(t, "127.0.0.1", "127.0.0.4", enbLn.Addr().(*sctp.Addr).Port)
	mmeSide, err := enbLn.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mmeSide.Close() })
	plmn := ident.MustPLMN("001", "01")
	e := &ENB{m: m, conn: mmeSide, setup: true, id: s1ap.GlobalENBID{PLMN: plmn, ID: 7}, tas: []s1ap.SupportedTA{{TAC: 1337, PLMNs: []ident.PLMN{plmn}}}}
	m.enbMu.Lock()
	m.enbs[e] = struct{}{}
	m.enbMu.Unlock()
	if _, err := peer.WriteMsg(write, 0, sbcPPID); err != nil {
		t.Fatal(err)
	}
	p := receivePDU(t, enbSide, sctp.PPIDS1AP)
	if p.Code != s1ap.ProcWriteReplaceWarning || !bytes.Equal(p.Get(s1ap.IDRepetitionPeriod), []byte{0, 30}) {
		t.Fatal("wrong S1AP write/repetition")
	}
	rsp = receivePDU(t, peer, sbcPPID)
	if rsp.Type != s1ap.Successful || !bytes.Equal(rsp.Get(sbcIDCause), []byte{0}) {
		t.Fatal("CBC write response")
	}
	scheduled := sbcap.AreaList{Kind: sbcap.AreaCells, Cells: []sbcap.AreaCell{{ECGI: sbcap.EUTRANCGI{PLMN: [3]byte(plmn), Cell: 0x701}}}}
	raw, err := sbcap.EncodeS1CompletedAreaList(scheduled)
	if err != nil {
		t.Fatal(err)
	}
	ack := s1ap.New(s1ap.Successful, s1ap.ProcWriteReplaceWarning, s1ap.Reject).Add(s1ap.IDMessageIdentifier, s1ap.Reject, s1ap.EncBit16(0x111d)).Add(s1ap.IDSerialNumber, s1ap.Reject, s1ap.EncBit16(0x8001)).Add(s1ap.IDBroadcastCompletedAreaList, s1ap.Ignore, raw)
	e.recordCBCResponse(ack)
	ind := receivePDU(t, peer, sbcPPID)
	reported, err := sbcap.DecodeCompletedAreaList(ind.Get(sbcap.IEBroadcastScheduledAreaList))
	if ind.Code != sbcap.ProcedureWriteReplaceWarningIndication || err != nil || len(reported.Cells) != 1 || reported.Cells[0].ECGI.Cell != 0x701 {
		t.Fatalf("wrong indication %+v %v", reported, err)
	}
	if _, err := peer.WriteMsg(fixture(t, exerciseStop), 0, sbcPPID); err != nil {
		t.Fatal(err)
	}
	kill := receivePDU(t, enbSide, sctp.PPIDS1AP)
	if kill.Code != s1ap.ProcKill || !bytes.Equal(kill.Get(s1ap.IDWarningAreaList), p.Get(s1ap.IDWarningAreaList)) {
		t.Fatal("CBC stop lost the original target area")
	}
	rsp = receivePDU(t, peer, sbcPPID)
	if rsp.Code != sbcStopWarning || !bytes.Equal(rsp.Get(sbcIDCause), []byte{0}) {
		t.Fatal("CBC stop response")
	}
}

// A response from an old association must not complete another eNodeB's
// pending request. A cancelled or timed-out transaction reports only the
// area information already observed.
func TestExerciseCorrelationAndPartialCompletion(t *testing.T) {
	m := exerciseMME(t)
	records := make(chan []byte, 3)
	s := &cbcSession{send: func(b []byte) error { records <- b; return nil }}
	e := &ENB{m: m, setup: true, id: s1ap.GlobalENBID{PLMN: ident.MustPLMN("001", "01"), ID: 1}}
	old := &ENB{m: m, setup: true, id: e.id}
	key := cbcTransactionKey{sbcStopWarning, [2]byte{0x11, 0x1d}, [2]byte{0x88, 2}}
	tx := &cbcTransaction{session: s, key: key, pending: map[*ENB]bool{e: true}, armed: true}
	m.warn.pending = map[cbcTransactionKey]*cbcTransaction{key: tx}
	p := s1ap.New(s1ap.Successful, s1ap.ProcKill, s1ap.Reject).Add(s1ap.IDMessageIdentifier, s1ap.Reject, key.id[:]).Add(s1ap.IDSerialNumber, s1ap.Reject, key.serial[:])
	old.recordCBCResponse(p)
	if len(tx.pending) != 1 {
		t.Fatal("stale eNodeB association completed current transaction")
	}
	e.recordCBCResponse(p)
	e.recordCBCResponse(p)
	var raw []byte
	select {
	case raw = <-records:
	case <-time.After(time.Second):
		t.Fatal("missing stop indication")
	}
	ind, err := s1ap.Decode(raw)
	if err != nil || ind.Code != sbcap.ProcedureStopWarningIndication {
		t.Fatalf("stop indication: %v %v", ind, err)
	}
	ids, err := sbcap.DecodeBroadcastEmptyAreaList(ind.Get(sbcap.IEBroadcastEmptyAreaList))
	if err != nil || len(ids) != 1 || !bytes.Equal(ids[0], s1ap.EncGlobalENBID(e.id)) {
		t.Fatalf("empty area %x %v", ids, err)
	}
	// This is the timeout callback's completion path. No radio reply was
	// received and no area may be claimed.
	key.proc = sbcWriteReplaceWarning
	tx = &cbcTransaction{session: s, key: key, pending: map[*ENB]bool{e: true}, armed: true}
	m.warn.mu.Lock()
	m.warn.pending[key] = tx
	m.finishExerciseLocked(tx)
	m.warn.mu.Unlock()
	select {
	case raw = <-records:
	case <-time.After(time.Second):
		t.Fatal("missing partial indication")
	}
	ind, err = s1ap.Decode(raw)
	if err != nil || ind.Code != sbcap.ProcedureWriteReplaceWarningIndication || ind.Get(sbcap.IEBroadcastScheduledAreaList) != nil {
		t.Fatalf("invented area on timeout: %+v %v", ind, err)
	}
}

func TestExerciseForwardsOnlyAuthenticatedRadioRestartAndFailure(t *testing.T) {
	m := exerciseMME(t)
	records := make(chan []byte, 2)
	s := &cbcSession{send: func(b []byte) error { records <- b; return nil }}
	m.warn.cbc = map[*cbcSession]bool{s: true}
	plmn := ident.MustPLMN("001", "01")
	e := &ENB{m: m, setup: true, id: s1ap.GlobalENBID{PLMN: plmn, ID: 7}}
	id := s1ap.EncGlobalENBID(e.id)
	cells := []sbcap.EUTRANCGI{{PLMN: [3]byte(plmn), Cell: 0x701}}
	// These 36.413 aligned PER values encode one cell, one TAC, and the
	// reporting eNodeB. They must be decoded before use in an SBc indication.
	cell := fixture(t, "000000f11000007010")
	tai := fixture(t, "00000000f1100539")
	for _, proc := range []uint8{s1ap.ProcPWSRestartIndication, s1ap.ProcPWSFailureIndication} {
		p := s1ap.New(s1ap.Initiating, proc, s1ap.Ignore).Add(s1ap.IDGlobalENBID, s1ap.Reject, id)
		var expected map[uint16][]byte
		var err error
		want := uint8(sbcap.ProcedurePWSFailureIndication)
		if proc == s1ap.ProcPWSRestartIndication {
			p.Add(182, s1ap.Reject, cell).Add(188, s1ap.Reject, tai)
			expected, err = sbcap.EncodeRestartInfo(sbcap.RestartInfo{GlobalENBID: id, Cells: cells, TAIs: []sbcap.TAI{{PLMN: [3]byte(plmn), TAC: 1337}}})
			want = sbcap.ProcedurePWSRestartIndication
		} else {
			p.Add(222, s1ap.Reject, cell)
			expected, err = sbcap.EncodeFailureInfo(sbcap.FailureInfo{GlobalENBID: id, Cells: cells})
		}
		if err != nil {
			t.Fatal(err)
		}
		e.forwardCBCNetworkIndication(p)
		select {
		case b := <-records:
			got, err := s1ap.Decode(b)
			if err != nil || got.Code != want {
				t.Fatalf("network indication %v %v", got, err)
			}
			for k, v := range expected {
				if !bytes.Equal(v, got.Get(k)) {
					t.Fatalf("wrong value for IE %d", k)
				}
			}
		default:
			t.Fatal("missing forwarded network indication")
		}
		p.IEs[0].Value = s1ap.EncGlobalENBID(s1ap.GlobalENBID{PLMN: plmn, ID: 8})
		e.forwardCBCNetworkIndication(p)
		if len(records) != 0 {
			t.Fatal("accepted Global eNodeB ID outside reporting association")
		}
	}
}

func TestExerciseActiveCBCProfilesAndCellRouting(t *testing.T) {
	const reserved = "00000080b500000a000500021114000b00028010000e001400020000f11000650000f11000c90000f11000ca000f40152000020000f11000650000f11000c90000f11000ca000a0002001e000700020001000340010f00104056005301410000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100140001000018400100"
	const cellSpecific = "000000809a00000900050002111d000b00028020000f40120000010000f1100000701000f11000008020000a0002001e000700020001000340010f00104056005301410000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100140001000018400100"
	m := exerciseMME(t)
	m.ops[0].cfg.TACs = []string{"101", "1337", "200-299"}
	d := sbcap.DecideInbound(fixture(t, reserved))
	if !d.Continue {
		t.Fatal("invalid golden operator fixture")
	}
	if _, _, err := m.exerciseS1Request(d.Procedure, d.Request); err == nil {
		t.Fatal("reserved Exercise automatically permitted")
	}
	m.cfg.PWS.OperatorExerciseTAIs = []string{"001-01/101", "001-01/201"}
	if _, _, err := m.exerciseS1Request(d.Procedure, d.Request); err == nil {
		t.Fatal("out-of-profile TAC accepted")
	}
	m.cfg.PWS.OperatorExerciseTAIs = append(m.cfg.PWS.OperatorExerciseTAIs, "001-01/202")
	scope, p, err := m.exerciseS1Request(d.Procedure, d.Request)
	if err != nil || len(scope.tais) != 3 || !bytes.Equal(p.Get(s1ap.IDWarningAreaList), s1ap.EncWarningAreaTAIs(scope.tais)) {
		t.Fatalf("operator TACs %v %v", scope, err)
	}
	two := uint16(2)
	d.Request.NumberOfBroadcasts = &two
	if _, _, err := m.exerciseS1Request(d.Procedure, d.Request); err == nil {
		t.Fatal("multi-broadcast operator Exercise accepted")
	}
	d = sbcap.DecideInbound(fixture(t, cellSpecific))
	if !d.Continue {
		t.Fatal("invalid golden cell fixture")
	}
	scope, p, err = m.exerciseS1Request(d.Procedure, d.Request)
	if err != nil || len(scope.cells) != 2 || !bytes.Equal(p.Get(s1ap.IDWarningAreaList), d.Request.WarningAreaList) {
		t.Fatalf("ordinary cell scope %v %v", scope, err)
	}
	target := &ENB{id: s1ap.GlobalENBID{PLMN: ident.MustPLMN("001", "01"), ID: 7}}
	if !scope.serves(target) {
		t.Fatal("missed selected cell")
	}
	target.id.ID = 8
	if !scope.serves(target) {
		t.Fatal("missed second selected cell")
	}
	target.id.ID = 9
	if scope.serves(target) {
		t.Fatal("selected unrelated site")
	}
	for _, id := range []uint16{0x1114, 0x1117, 0x1118} {
		d.Request.MessageIdentifier = [2]byte{byte(id >> 8), byte(id)}
		if _, _, err := m.exerciseS1Request(d.Procedure, d.Request); err == nil {
			t.Fatalf("accepted out-of-contract ID %x at cell scope", id)
		}
	}
}
