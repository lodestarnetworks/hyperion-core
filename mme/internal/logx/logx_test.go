package logx

import (
	"io"
	"log/slog"
	"strconv"
	"testing"
	"time"
)

func newTestLogger(size int) (*slog.Logger, *Ring) {
	ring := NewRing(size)
	lv := new(slog.LevelVar)
	lv.Set(slog.LevelDebug)
	return New(io.Discard, "json", lv, ring), ring
}

func TestRingWrapsAndKeepsOrder(t *testing.T) {
	log, ring := newTestLogger(5)
	for i := 0; i < 12; i++ {
		log.Info("line", "i", i)
	}
	got := ring.Recent(10, slog.LevelDebug, "")
	if len(got) != 5 {
		t.Fatalf("got %d entries, want 5", len(got))
	}
	for k, e := range got {
		if want := strconv.Itoa(7 + k); e.Attrs["i"] != want {
			t.Fatalf("entry %d has i=%s, want %s", k, e.Attrs["i"], want)
		}
	}
	if got := ring.Recent(2, slog.LevelDebug, ""); len(got) != 2 || got[1].Attrs["i"] != "11" {
		t.Fatalf("newest two entries wrong: %+v", got)
	}
}

func TestProblemsSurviveInfoNoiseAndGroup(t *testing.T) {
	log, ring := newTestLogger(10)
	log.Error("gateway path down", "gateway", "sgw-a", "peer", "192.0.2.1")
	log.Warn("SCTP association down", "enb", "enb-1", "peer", "192.0.2.10")
	log.Warn("SCTP association down", "enb", "enb-2", "peer", "192.0.2.11")
	log.Warn("SCTP association down", "enb", "enb-1", "peer", "192.0.2.10")
	for i := 0; i < 50; i++ {
		log.Info("attach accepted", "imsi", "001010000000001")
	}
	if got := ring.Recent(100, slog.LevelInfo, "association"); len(got) != 0 {
		t.Fatalf("info noise should have pushed warnings out of the main ring, got %d", len(got))
	}
	if got := ring.Recent(100, slog.LevelWarn, ""); len(got) != 4 {
		t.Fatalf("problem ring has %d entries, want 4", len(got))
	}
	if got := ring.Recent(100, slog.LevelError, ""); len(got) != 1 || got[0].Msg != "gateway path down" {
		t.Fatalf("error filter wrong: %+v", got)
	}
	rep := ring.Problems()
	if rep.Errors != 1 || rep.Warnings != 3 || rep.ErrorsHour != 1 || rep.WarningsHour != 3 || rep.LastError == nil {
		t.Fatalf("totals wrong: %+v", rep)
	}
	if len(rep.Problems) != 2 || rep.Problems[0].Msg != "gateway path down" {
		t.Fatalf("errors should sort first: %+v", rep.Problems)
	}
	sctp := rep.Problems[1]
	if sctp.Count != 3 || sctp.LastHour != 3 || len(sctp.Subjects) != 2 || sctp.Subjects[1] != "enb-1" {
		t.Fatalf("grouping wrong: %+v", sctp)
	}
	ring.ClearProblems()
	if rep := ring.Problems(); rep.Errors != 0 || len(rep.Problems) != 0 || rep.LastError != nil {
		t.Fatalf("clear left %+v", rep)
	}
	if got := ring.Recent(100, slog.LevelWarn, ""); len(got) != 4 {
		t.Fatalf("clearing counts must keep the log lines, got %d", len(got))
	}
}

func TestProblemSubjectsAreBounded(t *testing.T) {
	log, ring := newTestLogger(10)
	for i := 0; i < maxSubjects+3; i++ {
		log.Warn("diameter peer down", "peer", "hss-"+strconv.Itoa(i))
	}
	p := ring.Problems().Problems[0]
	if len(p.Subjects) != maxSubjects || p.MoreSubjects != 3 || p.Subjects[maxSubjects-1] != "hss-10" {
		t.Fatalf("subjects %v (+%d)", p.Subjects, p.MoreSubjects)
	}
}

func TestMinutesWindow(t *testing.T) {
	var m Minutes
	base := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	m.Add(base)
	m.Add(base.Add(30 * time.Minute))
	m.Add(base.Add(59 * time.Minute))
	if got := m.LastHour(base.Add(59 * time.Minute)); got != 3 {
		t.Fatalf("within the hour: %d", got)
	}
	if got := m.LastHour(base.Add(60 * time.Minute)); got != 2 {
		t.Fatalf("after the first minute expires: %d", got)
	}
	if got := m.LastHour(base.Add(3 * time.Hour)); got != 0 {
		t.Fatalf("long after: %d", got)
	}
}
