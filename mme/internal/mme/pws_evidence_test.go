package mme

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/pws/sbcap"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
)

// The cell broadcast control room reads the eNodeB inventory in the
// VectorCore field layout.
func TestENBInventoryFormat(t *testing.T) {
	m := exerciseMME(t)
	b, _ := json.Marshal(m.ENBInventory())
	if string(b) != "[]" {
		t.Fatalf("empty inventory must be a JSON array, got %s", b)
	}
	plmn := ident.MustPLMN("001", "02")
	home := &ENB{m: m, setup: true, addr: "192.0.2.1:56669", name: "home-1",
		id:  s1ap.GlobalENBID{PLMN: plmn, Kind: 1, ID: 1000001},
		tas: []s1ap.SupportedTA{{TAC: 2, PLMNs: []ident.PLMN{plmn}}}}
	macro := &ENB{m: m, setup: true, addr: "198.51.100.10:36412", name: "macro-1",
		id:  s1ap.GlobalENBID{PLMN: plmn, Kind: 0, ID: 1},
		tas: []s1ap.SupportedTA{{TAC: 1, PLMNs: []ident.PLMN{plmn, ident.MustPLMN("001", "01")}}}}
	pending := &ENB{m: m, addr: "192.0.2.1:9", id: s1ap.GlobalENBID{PLMN: plmn, ID: 9}} // no S1 Setup yet
	m.enbMu.Lock()
	m.enbs[home], m.enbs[macro], m.enbs[pending] = struct{}{}, struct{}{}, struct{}{}
	m.enbMu.Unlock()
	b, _ = json.Marshal(map[string]any{"count": len(m.ENBInventory()), "enbs": m.ENBInventory()})
	want := `{"count":2,"enbs":[` +
		`{"global_enb_id":"00102-0-1","enb_name":"macro-1","remote_addr":"198.51.100.10:36412","supported_tas":[{"TAC":1,"BroadcastPLMNs":[{"MCC":"001","MNC":"02"},{"MCC":"001","MNC":"01"}]}]},` +
		`{"global_enb_id":"00102-1-1000001","enb_name":"home-1","remote_addr":"192.0.2.1:56669","supported_tas":[{"TAC":2,"BroadcastPLMNs":[{"MCC":"001","MNC":"02"}]}]}]}`
	if string(b) != want {
		t.Fatalf("inventory\n got %s\nwant %s", b, want)
	}
}

type evidenceRow map[string]any

func readEvidence(t *testing.T, buf *bytes.Buffer) []evidenceRow {
	t.Helper()
	var rows []evidenceRow
	for _, line := range bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n")) {
		var r evidenceRow
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatalf("evidence line is not JSON: %q", line)
		}
		rows = append(rows, r)
	}
	return rows
}

// Each eNodeB response yields "area decoded" then "matched transaction", and
// the last one "transaction complete", in the fields the control room checks.
func TestPWSEvidenceLinesForControlRoom(t *testing.T) {
	m := exerciseMME(t)
	var buf bytes.Buffer
	m.pwsEvidence = slog.New(slog.NewJSONHandler(&buf, nil))
	plmn := ident.MustPLMN("001", "02")
	a := &ENB{m: m, setup: true, addr: "192.0.2.1:56669", id: s1ap.GlobalENBID{PLMN: plmn, Kind: 1, ID: 1000001}}
	b := &ENB{m: m, setup: true, addr: "192.0.2.1:3223", id: s1ap.GlobalENBID{PLMN: plmn, Kind: 1, ID: 1000002}}
	key := cbcTransactionKey{sbcWriteReplaceWarning, [2]byte{0x11, 0x14}, [2]byte{0xc0, 0x01}}
	// Silent: tracked for evidence only, so finishing sends nothing to a CBC.
	tx := &cbcTransaction{key: key, pending: map[*ENB]bool{a: true, b: true}, armed: true, silent: true}
	m.warn.pending = map[cbcTransactionKey]*cbcTransaction{key: tx}

	area, err := sbcap.EncodeS1CompletedAreaList(sbcap.AreaList{Kind: sbcap.AreaCells,
		Cells: []sbcap.AreaCell{{ECGI: sbcap.EUTRANCGI{PLMN: [3]byte(plmn), Cell: 0x701}}}})
	if err != nil {
		t.Fatal(err)
	}
	ack := s1ap.New(s1ap.Successful, s1ap.ProcWriteReplaceWarning, s1ap.Reject).
		Add(s1ap.IDMessageIdentifier, s1ap.Reject, key.id[:]).Add(s1ap.IDSerialNumber, s1ap.Reject, key.serial[:]).
		Add(s1ap.IDBroadcastCompletedAreaList, s1ap.Ignore, area)
	a.recordCBCResponse(ack)
	if rows := readEvidence(t, &buf); len(rows) != 2 {
		t.Fatalf("after the first response: %v", rows)
	}
	b.recordCBCResponse(ack)
	rows := readEvidence(t, &buf)
	if len(rows) != 5 {
		t.Fatalf("want 5 evidence lines, got %d: %v", len(rows), rows)
	}
	check := func(r evidenceRow, msg string, fields map[string]any) {
		t.Helper()
		if r["msg"] != msg {
			t.Fatalf("msg %v, want %q", r["msg"], msg)
		}
		for k, v := range fields {
			if r[k] != v {
				t.Fatalf("%s: %s=%v, want %v", msg, k, r[k], v)
			}
		}
	}
	for i, e := range []*ENB{a, b} {
		check(rows[2*i], "s1ap: PWS response area decoded", map[string]any{"responding_enb": e.addr,
			"source_asn1_type": "BroadcastCompletedAreaList", "area_entries": float64(1)})
		check(rows[2*i+1], "s1ap: PWS response matched transaction", map[string]any{"responding_enb": e.addr,
			"warning_identity": "0:1114:c001", "outcome": "successful"})
	}
	check(rows[4], "s1ap: PWS transaction complete", map[string]any{"warning_identity": "0:1114:c001",
		"completion_reason": "all-responses", "unanswered_enbs": float64(0)})
	if len(m.warn.pending) != 0 {
		t.Fatal("transaction not detached")
	}

	// A transaction that times out names how many eNodeBs never answered.
	buf.Reset()
	tx = &cbcTransaction{key: key, pending: map[*ENB]bool{a: true}, armed: true, silent: true}
	m.warn.mu.Lock()
	m.warn.pending[key] = tx
	m.finishExerciseLocked(tx)
	m.warn.mu.Unlock()
	rows = readEvidence(t, &buf)
	if len(rows) != 1 {
		t.Fatalf("timeout lines: %v", rows)
	}
	check(rows[0], "s1ap: PWS transaction complete", map[string]any{"completion_reason": "timeout", "unanswered_enbs": float64(1)})
}

// The evidence log is opened for appending when the MME starts.
func TestPWSEvidenceLogOpenedAtStart(t *testing.T) {
	m := exerciseMME(t)
	path := filepath.Join(t.TempDir(), "pws-evidence.log")
	if err := os.WriteFile(path, []byte("{\"msg\":\"earlier\"}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	m.cfg.PWS.EvidenceLog = path
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	m.pwsEvidenceFile, m.pwsEvidence = f, slog.New(slog.NewJSONHandler(f, nil))
	m.pwsEvidenceLog("s1ap: PWS transaction complete", "warning_identity", "0:1114:c001", "completion_reason", "all-responses")
	f.Close()
	b, _ := os.ReadFile(path)
	lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
	if len(lines) != 2 || !bytes.Contains(lines[0], []byte("earlier")) || !bytes.Contains(lines[1], []byte(`"completion_reason":"all-responses"`)) {
		t.Fatalf("evidence log not appended: %s", b)
	}
}
