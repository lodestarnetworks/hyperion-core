// Package metrics is a small, dependency-free Prometheus metrics registry
// with counters, gauges and histograms rendered in the text exposition
// format (version 0.0.4).
package metrics

import (
	"fmt"
	"io"
	"math"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type metric interface {
	write(w io.Writer)
}

// Registry holds metrics in registration order.
type Registry struct {
	mu    sync.Mutex
	items []metric
	start time.Time
}

// NewRegistry creates a registry.
func NewRegistry() *Registry { return &Registry{start: time.Now()} }

func (r *Registry) add(m metric) {
	r.mu.Lock()
	r.items = append(r.items, m)
	r.mu.Unlock()
}

// Render writes all metrics plus process metrics.
func (r *Registry) Render(w io.Writer) {
	r.mu.Lock()
	items := append([]metric(nil), r.items...)
	r.mu.Unlock()
	for _, m := range items {
		m.write(w)
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	fmt.Fprintf(w, "# HELP hyperion_process_goroutines Number of goroutines.\n# TYPE hyperion_process_goroutines gauge\nhyperion_process_goroutines %d\n", runtime.NumGoroutine())
	fmt.Fprintf(w, "# HELP hyperion_process_heap_bytes Heap bytes in use.\n# TYPE hyperion_process_heap_bytes gauge\nhyperion_process_heap_bytes %d\n", ms.HeapAlloc)
	fmt.Fprintf(w, "# HELP hyperion_process_uptime_seconds Seconds since start.\n# TYPE hyperion_process_uptime_seconds gauge\nhyperion_process_uptime_seconds %.0f\n", time.Since(r.start).Seconds())
}

func header(w io.Writer, name, help, typ string) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
}

func labelString(names, values []string) string {
	if len(names) == 0 {
		return ""
	}
	parts := make([]string, len(names))
	for i := range names {
		v := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(values[i])
		parts[i] = fmt.Sprintf(`%s="%s"`, names[i], v)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// Counter is a monotonically increasing value.
type Counter struct{ v atomic.Uint64 }

// Inc adds one.
func (c *Counter) Inc() { c.v.Add(1) }

// Add adds n.
func (c *Counter) Add(n uint64) { c.v.Add(n) }

// Value returns the current value.
func (c *Counter) Value() uint64 { return c.v.Load() }

// CounterVec is a family of counters keyed by label values.
type CounterVec struct {
	name, help string
	labels     []string
	mu         sync.RWMutex
	m          map[string]*Counter
	vals       map[string][]string
}

// NewCounterVec registers a counter family.
func (r *Registry) NewCounterVec(name, help string, labels ...string) *CounterVec {
	c := &CounterVec{name: name, help: help, labels: labels, m: map[string]*Counter{}, vals: map[string][]string{}}
	r.add(c)
	return c
}

// NewCounter registers a counter without labels.
func (r *Registry) NewCounter(name, help string) *Counter {
	return r.NewCounterVec(name, help).With()
}

// With returns the counter for the label values.
func (c *CounterVec) With(values ...string) *Counter {
	k := strings.Join(values, "\x00")
	c.mu.RLock()
	x, ok := c.m[k]
	c.mu.RUnlock()
	if ok {
		return x
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if x, ok = c.m[k]; !ok {
		x = &Counter{}
		c.m[k] = x
		c.vals[k] = append([]string(nil), values...)
	}
	return x
}

// Snapshot returns label-joined values (for the dashboard).
func (c *CounterVec) Snapshot() map[string]uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := map[string]uint64{}
	for k, v := range c.m {
		out[strings.Join(c.vals[k], "/")] = v.Value()
	}
	return out
}

func (c *CounterVec) write(w io.Writer) {
	header(w, c.name, c.help, "counter")
	c.mu.RLock()
	keys := make([]string, 0, len(c.m))
	for k := range c.m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(w, "%s%s %d\n", c.name, labelString(c.labels, c.vals[k]), c.m[k].Value())
	}
	c.mu.RUnlock()
}

// GaugeFunc reports a value computed at scrape time.
type GaugeFunc struct {
	name, help string
	labels     []string
	fn         func() map[string]float64
}

// NewGaugeFunc registers a gauge (or labelled gauge family when label is set)
// whose values come from fn; for an unlabelled gauge use key "".
func (r *Registry) NewGaugeFunc(name, help, label string, fn func() map[string]float64) {
	g := &GaugeFunc{name: name, help: help, fn: fn}
	if label != "" {
		g.labels = []string{label}
	}
	r.add(g)
}

func (g *GaugeFunc) write(w io.Writer) {
	header(w, g.name, g.help, "gauge")
	vals := g.fn()
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if len(g.labels) == 0 {
			fmt.Fprintf(w, "%s %g\n", g.name, vals[k])
		} else {
			fmt.Fprintf(w, "%s%s %g\n", g.name, labelString(g.labels, []string{k}), vals[k])
		}
	}
}

// Histogram tracks a distribution.
type Histogram struct {
	name, help string
	labels     []string
	bounds     []float64
	mu         sync.Mutex
	series     map[string]*hseries
	vals       map[string][]string
}

type hseries struct {
	counts []uint64
	sum    float64
	count  uint64
}

// NewHistogram registers a histogram family with upper bounds (seconds).
func (r *Registry) NewHistogram(name, help string, bounds []float64, labels ...string) *Histogram {
	h := &Histogram{name: name, help: help, labels: labels, bounds: bounds, series: map[string]*hseries{}, vals: map[string][]string{}}
	r.add(h)
	return h
}

// Observe records v for the label values.
func (h *Histogram) Observe(v float64, values ...string) {
	k := strings.Join(values, "\x00")
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.series[k]
	if !ok {
		s = &hseries{counts: make([]uint64, len(h.bounds))}
		h.series[k] = s
		h.vals[k] = append([]string(nil), values...)
	}
	for i, b := range h.bounds {
		if v <= b {
			s.counts[i]++
		}
	}
	s.sum += v
	s.count++
}

// Since observes the time elapsed since t0.
func (h *Histogram) Since(t0 time.Time, values ...string) {
	h.Observe(time.Since(t0).Seconds(), values...)
}

func (h *Histogram) write(w io.Writer) {
	header(w, h.name, h.help, "histogram")
	h.mu.Lock()
	defer h.mu.Unlock()
	keys := make([]string, 0, len(h.series))
	for k := range h.series {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		s := h.series[k]
		lv := h.vals[k]
		for i, b := range h.bounds {
			fmt.Fprintf(w, "%s_bucket%s %d\n", h.name, labelString(append(append([]string{}, h.labels...), "le"), append(append([]string{}, lv...), fmt.Sprint(b))), s.counts[i])
		}
		fmt.Fprintf(w, "%s_bucket%s %d\n", h.name, labelString(append(append([]string{}, h.labels...), "le"), append(append([]string{}, lv...), "+Inf")), s.count)
		fmt.Fprintf(w, "%s_sum%s %g\n", h.name, labelString(h.labels, lv), s.sum)
		fmt.Fprintf(w, "%s_count%s %d\n", h.name, labelString(h.labels, lv), s.count)
	}
}

// Quantile estimates a quantile from histogram buckets (for the UI).
func (h *Histogram) Quantile(q float64, values ...string) float64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.series[strings.Join(values, "\x00")]
	if !ok || s.count == 0 {
		return math.NaN()
	}
	target := uint64(math.Ceil(q * float64(s.count)))
	for i, c := range s.counts {
		if c >= target {
			return h.bounds[i]
		}
	}
	return math.Inf(1)
}

// LatencyBuckets are bucket bounds suited to signalling latency (seconds).
var LatencyBuckets = []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}
