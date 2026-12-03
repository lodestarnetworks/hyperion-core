package mme

import (
	"sort"
	"strings"
	"time"

	"lodestarnetworks.co.uk/mme/internal/logx"
)

const (
	failureGroups = 200 // distinct procedure, result and cause combinations kept
	failureIMSIs  = 8   // most recent distinct subscribers kept per group
)

// Failure groups failed or rejected subscriber procedures that share a
// procedure, result and cause, so the web UI can show patterns ("nine SIMs
// rejected with cause #15 this hour") instead of a scrolling event list.
type Failure struct {
	Procedure string    `json:"procedure"`
	Result    string    `json:"result"`
	Cause     string    `json:"cause,omitempty"` // "#15", or empty when the detail carries no cause
	Detail    string    `json:"detail"`          // of the latest occurrence
	Count     uint64    `json:"count"`
	LastHour  uint64    `json:"last_hour"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
	IMSIs     []string  `json:"imsis,omitempty"`
	MoreIMSIs int       `json:"more_imsis,omitempty"`
}

type failureGroup struct {
	Failure
	mins logx.Minutes
}

type failures struct {
	groups map[string]*failureGroup
	since  time.Time
}

// failedResult reports whether an event result counts as a failure. Aborted
// procedures (superseded by the UE) and informational results such as a UE
// in power saving mode are not failures.
func failedResult(result string) bool {
	switch result {
	case "reject", "rejected", "failure", "failed":
		return true
	}
	return false
}

// splitCause separates a leading "#N" cause from an event detail.
func splitCause(detail string) (cause, rest string) {
	if !strings.HasPrefix(detail, "#") {
		return "", detail
	}
	n := 1
	for n < len(detail) && detail[n] >= '0' && detail[n] <= '9' {
		n++
	}
	if n == 1 {
		return "", detail
	}
	return detail[:n], strings.TrimSpace(detail[n:])
}

// failureKey groups details that differ only in numbers (ports, counts,
// identifiers) together.
func failureKey(kind, result, cause, rest string) string {
	if cause != "" {
		return kind + "\x00" + result + "\x00" + cause
	}
	var b strings.Builder
	digits := false
	for _, r := range rest {
		if r >= '0' && r <= '9' {
			if !digits {
				b.WriteByte('N')
			}
			digits = true
			continue
		}
		digits = false
		b.WriteRune(r)
		if b.Len() >= 80 {
			break
		}
	}
	return kind + "\x00" + result + "\x00\x00" + b.String()
}

// recordFailure is called with evMu held.
func (m *MME) recordFailure(t time.Time, imsi, kind, result, detail string) {
	if imsi == "" || !failedResult(result) {
		return
	}
	if m.fails.groups == nil {
		m.fails.groups = map[string]*failureGroup{}
	}
	cause, rest := splitCause(detail)
	key := failureKey(kind, result, cause, rest)
	g := m.fails.groups[key]
	if g == nil {
		if len(m.fails.groups) >= failureGroups {
			var stale string
			var oldest time.Time
			for k, x := range m.fails.groups {
				if stale == "" || x.Last.Before(oldest) {
					stale, oldest = k, x.Last
				}
			}
			delete(m.fails.groups, stale)
		}
		g = &failureGroup{Failure: Failure{Procedure: kind, Result: result, Cause: cause, First: t}}
		m.fails.groups[key] = g
	}
	g.Count++
	g.Last = t
	g.Detail = rest
	g.mins.Add(t)
	for i, x := range g.IMSIs {
		if x == imsi {
			copy(g.IMSIs[i:], g.IMSIs[i+1:])
			g.IMSIs[len(g.IMSIs)-1] = imsi
			return
		}
	}
	if len(g.IMSIs) >= failureIMSIs {
		copy(g.IMSIs, g.IMSIs[1:])
		g.IMSIs = g.IMSIs[:len(g.IMSIs)-1]
		g.MoreIMSIs++
	}
	g.IMSIs = append(g.IMSIs, imsi)
}

// Failures returns grouped failed procedures and when counting started: those
// seen in the last hour first, in the order they first appeared, then older
// ones, newest first.
func (m *MME) Failures() ([]Failure, time.Time) {
	m.evMu.Lock()
	defer m.evMu.Unlock()
	now := time.Now()
	out := []Failure{}
	for _, g := range m.fails.groups {
		f := g.Failure
		f.LastHour = g.mins.LastHour(now)
		f.IMSIs = append([]string(nil), g.IMSIs...)
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].LastHour > 0) != (out[j].LastHour > 0) {
			return out[i].LastHour > 0
		}
		if out[i].LastHour > 0 {
			return out[i].First.Before(out[j].First)
		}
		return out[i].Last.After(out[j].Last)
	})
	since := m.fails.since
	if since.IsZero() {
		since = m.started
	}
	return out, since
}

// ClearFailures resets the grouped failure counts.
func (m *MME) ClearFailures() {
	m.evMu.Lock()
	m.fails = failures{since: time.Now()}
	m.evMu.Unlock()
}
