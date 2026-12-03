package web

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/metrics"
	"lodestarnetworks.co.uk/mme/internal/mme"
)

func passwordTestServer(t *testing.T, stateDir, configured string) *Server {
	t.Helper()
	cfg := config.Default()
	cfg.StateDir = stateDir
	cfg.Web.AdminPasswordHash = configured
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	r := metrics.NewRegistry()
	m, err := mme.New(cfg, &config.Resolved{OriginHost: "mme.example", OriginRealm: "example"}, r, log)
	if err != nil {
		t.Fatal(err)
	}
	return New(Deps{MME: m, Log: log, Registry: r, Version: "test"})
}

type webClient struct {
	t      *testing.T
	h      http.Handler
	cookie *http.Cookie
}

func (c *webClient) do(method, path, body string) (int, map[string]any) {
	c.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("X-Hyperion-CSRF", "1")
	req.Header.Set("Content-Type", "application/json")
	if c.cookie != nil {
		req.AddCookie(c.cookie)
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, req)
	for _, ck := range w.Result().Cookies() {
		if ck.Name == cookieName {
			c.cookie = ck
		}
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestDefaultPasswordMustBeChangedFirst(t *testing.T) {
	dir := t.TempDir()
	s := passwordTestServer(t, dir, "")
	c := &webClient{t: t, h: s.Handler()}

	if code, info := c.do("GET", "/api/login-info", ""); code != 200 || info["default_password"] != true {
		t.Fatalf("login info %d %v", code, info)
	}
	code, out := c.do("POST", "/api/login", `{"username":"admin","password":"admin"}`)
	if code != 200 || out["must_change"] != true {
		t.Fatalf("default sign-in: %d %v", code, out)
	}
	if code, out := c.do("GET", "/api/status", ""); code != http.StatusForbidden || out["must_change"] != true {
		t.Fatalf("other pages must wait for a new password: %d %v", code, out)
	}
	if code, out := c.do("GET", "/api/session", ""); code != 200 || out["must_change"] != true {
		t.Fatalf("session: %d %v", code, out)
	}
	for _, bad := range []string{"short", "admin", "ADMIN"} {
		if code, _ := c.do("POST", "/api/system/password", `{"new":"`+bad+`"}`); code != http.StatusUnprocessableEntity {
			t.Fatalf("password %q accepted: %d", bad, code)
		}
	}
	old := c.cookie
	if code, out := c.do("POST", "/api/system/password", `{"new":"my own password"}`); code != 200 {
		t.Fatalf("choosing a password: %d %v", code, out)
	}
	if c.cookie == old {
		t.Fatal("no fresh session after choosing a password")
	}
	if code, _ := c.do("GET", "/api/status", ""); code != 200 {
		t.Fatalf("the same browser should carry on: %d", code)
	}
	if code, info := c.do("GET", "/api/login-info", ""); code != 200 || info["default_password"] != false {
		t.Fatalf("login info after change: %v", info)
	}
	if code, _ := (&webClient{t: t, h: s.Handler()}).do("POST", "/api/login", `{"username":"admin","password":"admin"}`); code != http.StatusUnauthorized {
		t.Fatalf("the default password still works: %d", code)
	}
	b, err := os.ReadFile(filepath.Join(dir, PasswordFile))
	if err != nil || !CheckPassword(strings.TrimSpace(string(b)), "my own password") {
		t.Fatalf("password not stored in the state directory: %v", err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, PasswordFile)); fi.Mode().Perm() != 0o600 {
		t.Fatalf("password file mode %v", fi.Mode().Perm())
	}

	// After a restart the stored password wins over the default.
	s2 := passwordTestServer(t, dir, "")
	c2 := &webClient{t: t, h: s2.Handler()}
	if code, out := c2.do("POST", "/api/login", `{"username":"admin","password":"my own password"}`); code != 200 || out["must_change"] != false {
		t.Fatalf("stored password after restart: %d %v", code, out)
	}
	if code, _ := c2.do("POST", "/api/system/password", `{"current":"wrong","new":"another password"}`); code != http.StatusForbidden {
		t.Fatalf("a normal change needs the current password: %d", code)
	}
}

func TestConfiguredPasswordAndStateFileWins(t *testing.T) {
	dir := t.TempDir()
	h, _ := HashPassword("installer password")
	c := &webClient{t: t, h: passwordTestServer(t, dir, h).Handler()}
	if code, out := c.do("POST", "/api/login", `{"username":"admin","password":"installer password"}`); code != 200 || out["must_change"] != false {
		t.Fatalf("configured hash: %d %v", code, out)
	}
	if code, _ := (&webClient{t: t, h: passwordTestServer(t, dir, h).Handler()}).do("POST", "/api/login", `{"username":"admin","password":"admin"}`); code != http.StatusUnauthorized {
		t.Fatal("default password must not work when a hash is configured")
	}
	stored, _ := HashPassword("chosen in the UI")
	if err := os.WriteFile(filepath.Join(dir, PasswordFile), []byte(stored+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c = &webClient{t: t, h: passwordTestServer(t, dir, h).Handler()}
	if code, _ := c.do("POST", "/api/login", `{"username":"admin","password":"chosen in the UI"}`); code != 200 {
		t.Fatalf("the state file should win over the configured hash: %d", code)
	}
}

func TestRemovedBuiltinHSSSettings(t *testing.T) {
	if _, err := config.StripRemoved([]byte(`{"builtin_hss": {"enabled": true}}`)); err == nil {
		t.Fatal("a configuration relying on the built-in HSS must be refused")
	}
	b, err := config.StripRemoved([]byte(`{"mme": {"name": "x"}, "builtin_hss": {"enabled": false, "listen": "127.0.0.1:3868"}}`))
	if err != nil || strings.Contains(string(b), "builtin_hss") || !strings.Contains(string(b), `"name":"x"`) {
		t.Fatalf("switched-off section should be dropped: %s %v", b, err)
	}
}
