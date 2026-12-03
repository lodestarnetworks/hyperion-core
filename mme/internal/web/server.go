// Package web serves the Hyperion MME management UI, REST API, Prometheus
// metrics and Kubernetes-style health probes.
package web

import (
	"bytes"
	"context"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/logx"
	"lodestarnetworks.co.uk/mme/internal/metrics"
	"lodestarnetworks.co.uk/mme/internal/mme"
)

//go:embed static
var staticFS embed.FS

// Deps are the components the web server exposes.
type Deps struct {
	MME        *mme.MME
	Peers      func() []diameter.PeerStatus
	Registry   *metrics.Registry
	Ring       *logx.Ring
	LogLevel   *slog.LevelVar
	ConfigPath string
	Version    string
	Commit     string
	Log        *slog.Logger
	Restart    func()
}

// Server is the management HTTP(S) server.
type Server struct {
	d       Deps
	sess    *sessions
	pw      *adminPassword
	mu      sync.Mutex
	cfg     *config.Config // last saved configuration (may differ from running)
	pending bool
	series  *series
	httpSrv *http.Server
}

// New creates the server.
func New(d Deps) *Server {
	s := &Server{d: d, sess: newSessions(), cfg: d.MME.Config().Clone(), series: newSeries(360)}
	pw, err := loadAdminPassword(s.cfg.StateDir, s.cfg.Web.AdminPasswordHash)
	if err != nil {
		// Never fall back to the default password: nobody can sign in until
		// the file can be read.
		d.Log.Error("cannot read the web UI password; sign-in is disabled", "file", filepath.Join(s.cfg.StateDir, PasswordFile), "err", err)
		pw = &adminPassword{path: filepath.Join(s.cfg.StateDir, PasswordFile)}
	}
	s.pw = pw
	if pw.usingDefault() {
		d.Log.Warn("web UI uses the default password; it must be changed at first sign-in", "user", s.cfg.Web.AdminUser)
	}
	return s
}

// Handler builds the HTTP routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /readyz", s.ready)
	mux.HandleFunc("GET /readyz/serving", s.servingReady)
	mux.HandleFunc("GET /readyz/no-active-contexts", s.emptyContexts)
	mux.HandleFunc("GET /metrics", s.metrics)

	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("GET /api/login-info", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]bool{"default_password": s.pw.usingDefault()})
	})
	mux.HandleFunc("POST /api/logout", s.logout)
	mux.HandleFunc("GET /api/session", s.auth(s.session))
	mux.HandleFunc("GET /api/status", s.auth(s.status))
	mux.HandleFunc("GET /api/enbs", s.auth(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.d.MME.ENBInfos()) }))
	mux.HandleFunc("GET /api/ues", s.auth(s.ues))
	mux.HandleFunc("GET /api/ues/{imsi}", s.auth(s.ue))
	mux.HandleFunc("POST /api/ues/{imsi}/{action}", s.auth(s.ueAction))
	mux.HandleFunc("GET /api/events", s.auth(s.events))
	mux.HandleFunc("GET /api/timeseries", s.auth(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.series.snapshot()) }))
	mux.HandleFunc("GET /api/config", s.auth(s.getConfig))
	mux.HandleFunc("PUT /api/config", s.auth(s.putConfig))
	mux.HandleFunc("POST /api/config/validate", s.auth(s.validateConfig))
	mux.HandleFunc("GET /api/system", s.auth(s.system))
	mux.HandleFunc("POST /api/system/restart", s.auth(s.restart))
	mux.HandleFunc("POST /api/system/password", s.auth(s.password))
	mux.HandleFunc("POST /api/system/loglevel", s.auth(s.setLogLevel))
	mux.HandleFunc("GET /api/logs", s.auth(s.logs))
	mux.HandleFunc("GET /api/logs/stream", s.auth(s.logStream))
	mux.HandleFunc("GET /api/problems", s.auth(s.problems))
	mux.HandleFunc("POST /api/problems/clear", s.auth(s.clearProblems))
	mux.HandleFunc("GET /api/warnings", s.auth(s.warnings))
	mux.HandleFunc("POST /api/warnings", s.auth(s.sendWarning))
	mux.HandleFunc("DELETE /api/warnings/{id}/{serial}", s.auth(s.stopWarning))

	sub, _ := fs.Sub(staticFS, "static")
	files := http.FileServer(http.FS(sub))
	mux.Handle("GET /", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		files.ServeHTTP(w, r)
	}))
	return securityHeaders(mux)
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'")
		h.ServeHTTP(w, r)
	})
}

// Run serves until ctx ends. It also samples time series for the dashboard.
func (s *Server) Run(ctx context.Context) error {
	cfg := s.d.MME.Config()
	srv := &http.Server{Addr: cfg.Web.Listen, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second,
		ErrorLog: slog.NewLogLogger(s.d.Log.Handler(), slog.LevelDebug)}
	s.httpSrv = srv
	ln, err := net.Listen("tcp", cfg.Web.Listen)
	if err != nil {
		return fmt.Errorf("web listen %s: %w", cfg.Web.Listen, err)
	}
	scheme := "http"
	if cfg.Web.TLS != "off" {
		res := s.d.MME.Resolved()
		ips := append([]net.IP{}, res.S1IPs...)
		ips = append(ips, res.Detection.IP)
		cert, err := LoadOrCreateCert(cfg.Web.CertFile, cfg.Web.KeyFile, cfg.StateDir, ips)
		if err != nil {
			ln.Close()
			return fmt.Errorf("TLS certificate: %w", err)
		}
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		scheme = "https"
	}
	// Bind OAM before reporting the UI as started so a port conflict fails
	// startup atomically. A disabled OAM listener preserves lab operation.
	var oam *http.Server
	var oamListener net.Listener
	if cfg.Web.OAMListen != "" {
		if err := config.ValidateOAMListener(cfg.Web.OAMListen); err != nil {
			ln.Close()
			return err
		}
		oamListener, err = net.Listen("tcp", cfg.Web.OAMListen)
		if err != nil {
			ln.Close()
			return fmt.Errorf("OAM listen %s: %w", cfg.Web.OAMListen, err)
		}
		oam = &http.Server{Handler: s.oamHandler(), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
		s.d.Log.Info("read-only OAM listening", "address", oamListener.Addr().String())
	}

	host, port, _ := net.SplitHostPort(cfg.Web.Listen)
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = s.d.MME.Resolved().Detection.IP.String()
	}
	s.d.Log.Info("management UI listening", "url", fmt.Sprintf("%s://%s/", scheme, net.JoinHostPort(host, port)))
	sampling, samplingCancel := context.WithCancel(ctx)
	defer samplingCancel()
	go s.sampler(sampling)

	done := make(chan error, 2)
	go func() { done <- srv.Serve(ln) }()
	if oam != nil {
		go func() { done <- oam.Serve(oamListener) }()
	}
	var serveErr error
	select {
	case serveErr = <-done:
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if oam != nil {
		oam.Shutdown(sctx)
		oam.Close()
	}
	srv.Shutdown(sctx)
	srv.Close()
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	return nil
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func httpError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

const cookieName = "hyperion_session"

func (s *Server) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(cookieName)
		if err != nil {
			httpError(w, http.StatusUnauthorized, errUnauthorized.Error())
			return
		}
		sess, ok := s.sess.get(c.Value)
		if !ok {
			httpError(w, http.StatusUnauthorized, errUnauthorized.Error())
			return
		}
		if r.Method != http.MethodGet && r.Header.Get("X-Hyperion-CSRF") != "1" {
			httpError(w, http.StatusForbidden, "missing CSRF header")
			return
		}
		if sess.mustChange && !mustChangeAllowed[r.Method+" "+r.URL.Path] {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			json.NewEncoder(w).Encode(map[string]any{"error": "choose a new password first", "must_change": true})
			return
		}
		r.Header.Set("X-Hyperion-User", sess.user)
		h(w, r)
	}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if s.sess.throttled(ip) {
		httpError(w, http.StatusTooManyRequests, "too many failed logins; try again in a few minutes")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		httpError(w, http.StatusBadRequest, "bad request")
		return
	}
	s.mu.Lock()
	user := s.cfg.Web.AdminUser
	s.mu.Unlock()
	if userMatch(req.Username, user) && s.pw.check(req.Password) {
		must := s.pw.usingDefault()
		s.startSession(w, r, user, must)
		s.d.Log.Info("web login", "user", user, "from", ip, "default_password", must)
		writeJSON(w, map[string]any{"user": user, "must_change": must})
		return
	}
	s.sess.failed(ip)
	s.d.Log.Warn("web login failed", "user", req.Username, "from", ip)
	time.Sleep(500 * time.Millisecond)
	httpError(w, http.StatusUnauthorized, "invalid username or password")
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		s.sess.drop(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, map[string]bool{"ok": true})
}

// mustChangeAllowed lists what a session signed in with the default password
// may do: find out it must choose a password, choose it, or sign out.
var mustChangeAllowed = map[string]bool{"GET /api/session": true, "POST /api/system/password": true}

// startSession issues a session cookie.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, user string, mustChange bool) {
	s.mu.Lock()
	hours := s.cfg.Web.SessionHours
	s.mu.Unlock()
	if hours <= 0 {
		hours = 12
	}
	tok := s.sess.create(user, time.Duration(hours)*time.Hour, mustChange)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", HttpOnly: true, Secure: r.TLS != nil,
		SameSite: http.SameSiteStrictMode, MaxAge: hours * 3600})
}

// sessionOf returns the caller's session; the auth wrapper has checked it.
func (s *Server) sessionOf(r *http.Request) session {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return session{}
	}
	sess, _ := s.sess.get(c.Value)
	return sess
}

func (s *Server) session(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{"user": r.Header.Get("X-Hyperion-User"), "version": s.d.Version,
		"must_change": s.sessionOf(r).mustChange})
}

func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	ok, why := s.d.MME.Ready()
	if ok && s.d.Peers != nil {
		open := false
		for _, p := range s.d.Peers() {
			if p.State == "open" {
				open = true
			}
		}
		if !open {
			ok, why = false, "no open Diameter (S6a) peer"
		}
	}
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	io.WriteString(w, why+"\n")
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	public := s.cfg.Web.MetricsPublic
	s.mu.Unlock()
	if !public {
		c, err := r.Cookie(cookieName)
		if err != nil {
			httpError(w, http.StatusUnauthorized, "metrics require authentication (web.metrics_public=false)")
			return
		}
		if _, ok := s.sess.get(c.Value); !ok {
			httpError(w, http.StatusUnauthorized, errUnauthorized.Error())
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	s.d.Registry.Render(w)
}

// ---- status ----

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	m := s.d.MME
	cfg := m.Config()
	res := m.Resolved()
	host, _ := os.Hostname()
	var peers []diameter.PeerStatus
	if s.d.Peers != nil {
		peers = s.d.Peers()
	}
	var plmns []string
	for _, o := range cfg.Operators {
		plmns = append(plmns, fmt.Sprintf("%s (%s-%s)", o.Name, o.MCC, o.MNC))
	}
	ready, why := m.Ready()
	s.mu.Lock()
	pending := s.pending
	s.mu.Unlock()
	writeJSON(w, map[string]any{
		"version": s.d.Version, "commit": s.d.Commit, "hostname": host, "go": runtime.Version(),
		"name": cfg.MME.Name, "mmegi": cfg.MME.GroupID, "mmec": cfg.MME.Code, "relative_capacity": cfg.MME.RelativeCapacity,
		"operators": plmns, "resolved": res, "s1_port": cfg.Network.S1Port, "s11_port": cfg.Network.S11Port,
		"stats": m.Stats(), "gateways": m.GatewayStatus(), "diameter": peers, "procedures": m.ProcedureCounts(),
		"events": m.Events(25), "ready": ready, "ready_reason": why, "restart_required": pending,
		"pool": m.PoolStatus(), "vlrs": m.VLRStatus(), "warnings": len(m.Warnings()),
	})
}

func (s *Server) ues(w http.ResponseWriter, r *http.Request) {
	list := s.d.MME.UEs()
	if q := strings.TrimSpace(r.URL.Query().Get("q")); q != "" {
		var f []mme.UESummary
		for _, u := range list {
			if strings.Contains(u.IMSI, q) || strings.Contains(u.MSISDN, q) || strings.Contains(u.GUTI, q) ||
				strings.Contains(u.IMEISV, q) || containsIP(u, q) {
				f = append(f, u)
			}
		}
		list = f
	}
	if list == nil {
		list = []mme.UESummary{}
	}
	writeJSON(w, list)
}

func containsIP(u mme.UESummary, q string) bool {
	for _, p := range u.PDNs {
		if strings.Contains(p.IPv4, q) || strings.Contains(p.IPv6, q) {
			return true
		}
	}
	return false
}

func (s *Server) ue(w http.ResponseWriter, r *http.Request) {
	u, ok := s.d.MME.UE(r.PathValue("imsi"))
	if !ok {
		httpError(w, http.StatusNotFound, "unknown IMSI")
		return
	}
	writeJSON(w, u)
}

func (s *Server) ueAction(w http.ResponseWriter, r *http.Request) {
	imsi, action := r.PathValue("imsi"), r.PathValue("action")
	switch action {
	case "detach", "detach-reattach", "release", "page", "purge":
	default:
		httpError(w, http.StatusBadRequest, "unknown action")
		return
	}
	s.d.Log.Info("operator action", "imsi", imsi, "action", action, "user", r.Header.Get("X-Hyperion-User"))
	if err := s.d.MME.Admin(imsi, action); err != nil {
		httpError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	writeJSON(w, s.d.MME.Events(n))
}

// ---- configuration ----

func redacted(c *config.Config) *config.Config {
	x := c.Clone()
	if x.Web.AdminPasswordHash != "" {
		x.Web.AdminPasswordHash = "********"
	}
	return x
}

func (s *Server) getConfig(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	c := redacted(s.cfg)
	s.mu.Unlock()
	writeJSON(w, map[string]any{"config": c, "interfaces": config.Interfaces(), "path": s.d.ConfigPath,
		"resolved": s.d.MME.Resolved()})
}

func (s *Server) decodeConfig(r *http.Request) (*config.Config, error) {
	c := config.Default()
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	// Older exported files may carry settings of removed features.
	if raw, err = config.StripRemoved(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	s.mu.Lock()
	if c.Web.AdminPasswordHash == "********" || c.Web.AdminPasswordHash == "" {
		c.Web.AdminPasswordHash = s.cfg.Web.AdminPasswordHash
	}
	s.mu.Unlock()
	return c, c.Validate()
}

func (s *Server) validateConfig(w http.ResponseWriter, r *http.Request) {
	c, err := s.decodeConfig(r)
	if err != nil {
		httpError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	res, _ := c.Resolve()
	writeJSON(w, map[string]any{"valid": true, "resolved": res})
}

func (s *Server) putConfig(w http.ResponseWriter, r *http.Request) {
	c, err := s.decodeConfig(r)
	if err != nil {
		httpError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if running := s.d.MME.Config().PWS; running.ExerciseOnly && !reflect.DeepEqual(running, c.PWS) {
		httpError(w, http.StatusForbidden, "the guarded CBC profile is managed on the host")
		return
	}
	if err := c.Save(s.d.ConfigPath); err != nil {
		httpError(w, http.StatusInternalServerError, "save failed: "+err.Error())
		return
	}
	s.mu.Lock()
	s.cfg = c
	s.pending = true
	s.mu.Unlock()
	s.d.Log.Info("configuration saved; restart to apply", "path", s.d.ConfigPath, "user", r.Header.Get("X-Hyperion-User"))
	writeJSON(w, map[string]any{"saved": true, "restart_required": true})
}

// ---- system ----

func (s *Server) system(w http.ResponseWriter, r *http.Request) {
	host, _ := os.Hostname()
	var osRelease string
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "PRETTY_NAME=") {
				osRelease = strings.Trim(strings.TrimPrefix(l, "PRETTY_NAME="), `"`)
			}
		}
	}
	var load string
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		load = strings.Join(strings.Fields(string(b))[:3], " ")
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	writeJSON(w, map[string]any{"hostname": host, "os": osRelease, "kernel": kernel(), "load": load, "cpus": runtime.NumCPU(),
		"go": runtime.Version(), "version": s.d.Version, "commit": s.d.Commit, "pid": os.Getpid(),
		"heap_mb": ms.HeapAlloc / (1 << 20), "goroutines": runtime.NumGoroutine(), "interfaces": config.Interfaces(),
		"resolved": s.d.MME.Resolved(), "config_path": s.d.ConfigPath, "log_level": s.d.LogLevel.Level().String(),
		"started_at": s.d.MME.Stats().StartedAt})
}

func kernel() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return runtime.GOOS
	}
	return strings.TrimSpace(string(b))
}

func (s *Server) restart(w http.ResponseWriter, r *http.Request) {
	s.d.Log.Warn("restart requested from web UI", "user", r.Header.Get("X-Hyperion-User"))
	writeJSON(w, map[string]bool{"restarting": true})
	if s.d.Restart != nil {
		go func() {
			time.Sleep(500 * time.Millisecond)
			s.d.Restart()
		}()
	}
}

func (s *Server) password(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		httpError(w, http.StatusBadRequest, "bad request")
		return
	}
	sess := s.sessionOf(r)
	// A session signed in with the default password has just proved it.
	if !sess.mustChange && !s.pw.check(req.Current) {
		httpError(w, http.StatusForbidden, "current password is wrong")
		return
	}
	if err := s.pw.set(sess.user, req.New); err != nil {
		code := http.StatusUnprocessableEntity
		if !errors.Is(err, errPasswordShort) && !errors.Is(err, errPasswordDefault) {
			code = http.StatusInternalServerError
		}
		httpError(w, code, err.Error())
		return
	}
	// Every other session ends; this one continues with the new password.
	s.sess.dropAll()
	s.startSession(w, r, sess.user, false)
	s.d.Log.Info("admin password changed", "user", sess.user, "file", s.pw.path)
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) setLogLevel(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Level string `json:"level"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 512)).Decode(&req); err != nil {
		httpError(w, http.StatusBadRequest, "bad request")
		return
	}
	s.d.LogLevel.Set(logx.ParseLevel(req.Level))
	writeJSON(w, map[string]string{"level": s.d.LogLevel.Level().String()})
}

func (s *Server) logs(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	if n <= 0 || n > 5000 {
		n = 500
	}
	writeJSON(w, s.d.Ring.Recent(n, logx.ParseLevel(r.URL.Query().Get("level")), r.URL.Query().Get("q")))
}

func (s *Server) logStream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		httpError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	ch, cancel := s.d.Ring.Subscribe()
	defer cancel()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case e := <-ch:
			b, _ := json.Marshal(e)
			fmt.Fprintf(w, "data: %s\n\n", b)
			fl.Flush()
		case <-ping.C:
			io.WriteString(w, ": ping\n\n")
			fl.Flush()
		}
	}
}

// ---- time series ----

type sample struct {
	T         int64  `json:"t"`
	ENBs      int    `json:"enbs"`
	Connected int    `json:"connected"`
	Idle      int    `json:"idle"`
	PDNs      int    `json:"pdns"`
	Bearers   int    `json:"bearers"`
	Attaches  uint64 `json:"attaches"`
	Failures  uint64 `json:"failures"`
}

type series struct {
	mu  sync.Mutex
	buf []sample
	max int
}

func newSeries(n int) *series { return &series{max: n} }

func (x *series) add(s sample) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if len(x.buf) >= x.max {
		x.buf = x.buf[1:]
	}
	x.buf = append(x.buf, s)
}

func (x *series) snapshot() []sample {
	x.mu.Lock()
	defer x.mu.Unlock()
	return append([]sample{}, x.buf...)
}

func (s *Server) sampler(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	take := func() {
		st := s.d.MME.Stats()
		pc := s.d.MME.ProcedureCounts()
		s.series.add(sample{T: time.Now().Unix(), ENBs: st.ENBs, Connected: st.Connected, Idle: st.Idle, PDNs: st.PDNs,
			Bearers: st.Bearers, Attaches: pc["attach/success"], Failures: pc["attach/failure"] + pc["attach/reject"]})
	}
	take()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			take()
		}
	}
}
