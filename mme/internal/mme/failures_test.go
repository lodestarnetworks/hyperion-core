package mme

import (
	"testing"
	"time"
)

func TestFailuresGroupByCauseAndIgnoreNonFailures(t *testing.T) {
	m := &MME{started: time.Now()}
	now := time.Now()
	m.recordFailure(now, "001010000000001", "attach", "reject", "#15 not on the admission allow-list")
	m.recordFailure(now, "001010000000002", "attach", "reject", "#15 not on the admission allow-list")
	m.recordFailure(now, "001010000000001", "attach", "reject", "#15 not on the admission allow-list")
	m.recordFailure(now, "001010000000003", "pdn-connectivity", "failure", "SGW 10 timed out after 3 tries")
	m.recordFailure(now, "001010000000004", "pdn-connectivity", "failure", "SGW 11 timed out after 3 tries")
	m.recordFailure(now, "001010000000005", "attach", "aborted", "superseded by another event")
	m.recordFailure(now, "", "s1-setup", "failure", "enb unknown PLMN/TAC")
	m.recordFailure(now, "001010000000006", "sms-mt", "absent", "UE in power saving mode")

	got, since := m.Failures()
	if since.IsZero() {
		t.Fatal("no start time")
	}
	if len(got) != 2 {
		t.Fatalf("got %d groups, want 2: %+v", len(got), got)
	}
	byProc := map[string]Failure{}
	for _, f := range got {
		byProc[f.Procedure] = f
	}
	a := byProc["attach"]
	if a.Cause != "#15" || a.Count != 3 || a.LastHour != 3 || len(a.IMSIs) != 2 || a.IMSIs[1] != "001010000000001" ||
		a.Detail != "not on the admission allow-list" {
		t.Fatalf("attach group wrong: %+v", a)
	}
	if p := byProc["pdn-connectivity"]; p.Count != 2 || p.Cause != "" || p.Detail != "SGW 11 timed out after 3 tries" {
		t.Fatalf("details that differ only in numbers should group: %+v", p)
	}
	m.ClearFailures()
	if got, _ := m.Failures(); len(got) != 0 {
		t.Fatalf("clear left %+v", got)
	}
}

func TestSplitCause(t *testing.T) {
	for _, c := range []struct{ in, cause, rest string }{
		{"#15 not allowed", "#15", "not allowed"},
		{"#9", "#9", ""},
		{"#x odd", "", "#x odd"},
		{"no cause here", "", "no cause here"},
	} {
		if cause, rest := splitCause(c.in); cause != c.cause || rest != c.rest {
			t.Errorf("splitCause(%q) = %q, %q", c.in, cause, rest)
		}
	}
}
