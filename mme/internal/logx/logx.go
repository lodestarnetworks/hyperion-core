// Package logx builds the MME's structured logger: JSON or text to stdout
// (journald / container logs) plus an in-memory ring buffer with live
// subscribers that feeds the web UI log viewer.
//
// Warnings and errors are also kept in a ring of their own, so busy info
// logging cannot push them out, and are grouped by message so the web UI can
// show what is going wrong, how often and since when.
package logx

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"
)

// Entry is one buffered log record.
type Entry struct {
	Seq   uint64            `json:"seq"`
	Time  time.Time         `json:"time"`
	Level string            `json:"level"`
	Msg   string            `json:"msg"`
	Attrs map[string]string `json:"attrs,omitempty"`
}

const (
	problemLines  = 2000 // warnings and errors kept for the log viewer
	problemGroups = 300  // distinct messages tracked; the stalest is dropped
	maxSubjects   = 8    // distinct subjects remembered per group
)

// subjectKeys name what a warning or error is about, in order of preference.
var subjectKeys = []string{"enb", "gateway", "sgw", "pgw", "vlr", "peer", "address", "addr", "imsi"}

// Problem is one group of warnings or errors that share a message.
type Problem struct {
	Level        string            `json:"level"`
	Msg          string            `json:"msg"`
	Count        uint64            `json:"count"`
	LastHour     uint64            `json:"last_hour"`
	First        time.Time         `json:"first"`
	Last         time.Time         `json:"last"`
	Attrs        map[string]string `json:"attrs,omitempty"` // of the latest occurrence
	Subjects     []string          `json:"subjects,omitempty"`
	MoreSubjects int               `json:"more_subjects,omitempty"`
}

// ProblemReport summarises warnings and errors since the ring was created or
// last cleared.
type ProblemReport struct {
	Since        time.Time  `json:"since"`
	Errors       uint64     `json:"errors"`
	Warnings     uint64     `json:"warnings"`
	ErrorsHour   uint64     `json:"errors_last_hour"`
	WarningsHour uint64     `json:"warnings_last_hour"`
	LastError    *time.Time `json:"last_error,omitempty"`
	LastWarning  *time.Time `json:"last_warning,omitempty"`
	Problems     []Problem  `json:"problems"`
}

// Minutes counts occurrences per minute over the last hour.
type Minutes struct {
	stamp [60]int64 // unix minute held by each slot
	n     [60]uint32
}

// Add counts one occurrence at t.
func (m *Minutes) Add(t time.Time) {
	u := t.Unix() / 60
	i := u % 60
	if m.stamp[i] != u {
		m.stamp[i], m.n[i] = u, 0
	}
	m.n[i]++
}

// LastHour returns the occurrences in the hour up to now.
func (m *Minutes) LastHour(now time.Time) uint64 {
	u := now.Unix() / 60
	var s uint64
	for i := range m.n {
		if age := u - m.stamp[i]; age >= 0 && age < 60 {
			s += uint64(m.n[i])
		}
	}
	return s
}

// circ is a fixed-size circular buffer of entries.
type circ struct {
	buf   []Entry
	size  int
	start int // index of the oldest entry once the buffer is full
}

func (c *circ) push(e Entry) {
	if len(c.buf) < c.size {
		c.buf = append(c.buf, e)
		return
	}
	c.buf[c.start] = e
	c.start = (c.start + 1) % c.size
}

// at returns the i-th oldest entry.
func (c *circ) at(i int) Entry { return c.buf[(c.start+i)%len(c.buf)] }

type group struct {
	Problem
	mins Minutes
}

// Ring stores recent entries and fans them out to subscribers.
type Ring struct {
	mu    sync.Mutex
	lines circ
	probs circ
	seq   uint64
	subs  map[chan Entry]struct{}

	groups            map[string]*group
	since             time.Time
	errors, warnings  uint64
	errMins, warnMins Minutes
	lastErr, lastWarn time.Time
	now               func() time.Time
}

// NewRing creates a ring of the given capacity.
func NewRing(size int) *Ring {
	if size <= 0 {
		size = 1000
	}
	return &Ring{lines: circ{size: size}, probs: circ{size: problemLines}, subs: map[chan Entry]struct{}{},
		groups: map[string]*group{}, since: time.Now(), now: time.Now}
}

func (r *Ring) add(e Entry, lvl slog.Level) {
	r.mu.Lock()
	r.seq++
	e.Seq = r.seq
	r.lines.push(e)
	if lvl >= slog.LevelWarn {
		r.addProblem(e, lvl)
	}
	for ch := range r.subs {
		select {
		case ch <- e:
		default:
		}
	}
	r.mu.Unlock()
}

func (r *Ring) addProblem(e Entry, lvl slog.Level) {
	r.probs.push(e)
	if lvl >= slog.LevelError {
		r.errors++
		r.errMins.Add(e.Time)
		r.lastErr = e.Time
	} else {
		r.warnings++
		r.warnMins.Add(e.Time)
		r.lastWarn = e.Time
	}
	key := e.Level + "\x00" + e.Msg
	g := r.groups[key]
	if g == nil {
		if len(r.groups) >= problemGroups {
			r.dropStalest()
		}
		g = &group{Problem: Problem{Level: e.Level, Msg: e.Msg, First: e.Time}}
		r.groups[key] = g
	}
	g.Count++
	g.Last = e.Time
	g.Attrs = e.Attrs
	g.mins.Add(e.Time)
	for _, k := range subjectKeys {
		if v := e.Attrs[k]; v != "" {
			g.addSubject(v)
			break
		}
	}
}

func (g *group) addSubject(v string) {
	for i, s := range g.Subjects {
		if s == v {
			// Keep the most recent subjects at the end.
			copy(g.Subjects[i:], g.Subjects[i+1:])
			g.Subjects[len(g.Subjects)-1] = v
			return
		}
	}
	if len(g.Subjects) >= maxSubjects {
		copy(g.Subjects, g.Subjects[1:])
		g.Subjects = g.Subjects[:len(g.Subjects)-1]
		g.MoreSubjects++
	}
	g.Subjects = append(g.Subjects, v)
}

func (r *Ring) dropStalest() {
	var key string
	var oldest time.Time
	for k, g := range r.groups {
		if key == "" || g.Last.Before(oldest) {
			key, oldest = k, g.Last
		}
	}
	delete(r.groups, key)
}

// Recent returns up to n most recent entries at or above level. Asking for
// warnings or errors searches the separate problem ring, which reaches
// further back than the main one.
func (r *Ring) Recent(n int, minLevel slog.Level, filter string) []Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	src := &r.lines
	if minLevel >= slog.LevelWarn {
		src = &r.probs
	}
	var out []Entry
	for i := len(src.buf) - 1; i >= 0 && len(out) < n; i-- {
		e := src.at(i)
		if parseLevel(e.Level) < minLevel {
			continue
		}
		if filter != "" && !matches(e, filter) {
			continue
		}
		out = append(out, e)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// Problems returns the grouped warnings and errors: groups seen in the last
// hour first, errors before warnings, in the order they first appeared so the
// list does not reshuffle on every refresh; then older ones, newest first.
func (r *Ring) Problems() ProblemReport {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	rep := ProblemReport{Since: r.since, Errors: r.errors, Warnings: r.warnings,
		ErrorsHour: r.errMins.LastHour(now), WarningsHour: r.warnMins.LastHour(now), Problems: []Problem{}}
	if !r.lastErr.IsZero() {
		t := r.lastErr
		rep.LastError = &t
	}
	if !r.lastWarn.IsZero() {
		t := r.lastWarn
		rep.LastWarning = &t
	}
	for _, g := range r.groups {
		p := g.Problem
		p.LastHour = g.mins.LastHour(now)
		p.Subjects = append([]string(nil), g.Subjects...)
		rep.Problems = append(rep.Problems, p)
	}
	sort.Slice(rep.Problems, func(i, j int) bool {
		a, b := rep.Problems[i], rep.Problems[j]
		if (a.LastHour > 0) != (b.LastHour > 0) {
			return a.LastHour > 0
		}
		if a.LastHour > 0 {
			if a.Level != b.Level {
				return a.Level == slog.LevelError.String()
			}
			return a.First.Before(b.First)
		}
		return a.Last.After(b.Last)
	})
	return rep
}

// ClearProblems resets the grouped counts; the log lines themselves stay.
func (r *Ring) ClearProblems() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.groups = map[string]*group{}
	r.since = r.now()
	r.errors, r.warnings = 0, 0
	r.errMins, r.warnMins = Minutes{}, Minutes{}
	r.lastErr, r.lastWarn = time.Time{}, time.Time{}
}

func matches(e Entry, f string) bool {
	f = strings.ToLower(f)
	if strings.Contains(strings.ToLower(e.Msg), f) {
		return true
	}
	for k, v := range e.Attrs {
		if strings.Contains(strings.ToLower(k+"="+v), f) {
			return true
		}
	}
	return false
}

// Subscribe returns a channel of new entries and a cancel function.
func (r *Ring) Subscribe() (<-chan Entry, func()) {
	ch := make(chan Entry, 256)
	r.mu.Lock()
	r.subs[ch] = struct{}{}
	r.mu.Unlock()
	return ch, func() {
		r.mu.Lock()
		delete(r.subs, ch)
		r.mu.Unlock()
	}
}

func parseLevel(s string) slog.Level {
	var l slog.Level
	_ = l.UnmarshalText([]byte(s))
	return l
}

type handler struct {
	next  slog.Handler
	ring  *Ring
	attrs []slog.Attr
	group string
	level *slog.LevelVar
}

func (h *handler) Enabled(_ context.Context, l slog.Level) bool { return l >= h.level.Level() }

func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	e := Entry{Time: r.Time, Level: r.Level.String(), Msg: r.Message, Attrs: map[string]string{}}
	for _, a := range h.attrs {
		e.Attrs[a.Key] = a.Value.String()
	}
	r.Attrs(func(a slog.Attr) bool {
		e.Attrs[a.Key] = fmt.Sprint(a.Value.Any())
		return true
	})
	h.ring.add(e, r.Level)
	return h.next.Handle(ctx, r)
}

func (h *handler) WithAttrs(as []slog.Attr) slog.Handler {
	n := *h
	n.attrs = append(append([]slog.Attr{}, h.attrs...), as...)
	n.next = h.next.WithAttrs(as)
	return &n
}

func (h *handler) WithGroup(name string) slog.Handler {
	n := *h
	n.group = name
	n.next = h.next.WithGroup(name)
	return &n
}

// New builds a logger writing to out in the given format ("json"/"text").
func New(out io.Writer, format string, level *slog.LevelVar, ring *Ring) *slog.Logger {
	opts := &slog.HandlerOptions{Level: level}
	var base slog.Handler
	if format == "text" {
		base = slog.NewTextHandler(out, opts)
	} else {
		base = slog.NewJSONHandler(out, opts)
	}
	return slog.New(&handler{next: base, ring: ring, level: level})
}

// ParseLevel parses a level name, defaulting to info.
func ParseLevel(s string) slog.Level {
	var l slog.Level
	if err := l.UnmarshalText([]byte(s)); err != nil {
		return slog.LevelInfo
	}
	return l
}
