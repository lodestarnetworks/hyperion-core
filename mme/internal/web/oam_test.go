package web

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/metrics"
	"lodestarnetworks.co.uk/mme/internal/mme"
)

func oamTestServer(t *testing.T) (*Server, *config.Config) {
	t.Helper()
	cfg := config.Default()
	cfg.MME.GroupID, cfg.MME.Code = 2, 1
	cfg.Web.Listen = "127.0.0.1:0"
	cfg.Web.OAMListen = "127.0.0.1:8085"
	cfg.Operators = []config.Operator{{MCC: "001", MNC: "01", TACs: []string{"1"}}}
	cfg.Diameter.Peers = []config.DiameterPeer{{Name: "hss", Host: "hss.example", Realm: "example", Address: "127.0.0.5:3868", Applications: []string{"s6a", "s13"}}, {Name: "sms", Host: "sms.example", Realm: "example", Address: "127.0.0.6:3875", Applications: []string{"sgd"}}}
	r := metrics.NewRegistry()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m, err := mme.New(cfg, &config.Resolved{OriginHost: "mme.example", OriginRealm: "example"}, r, log)
	if err != nil {
		t.Fatal(err)
	}
	return New(Deps{MME: m, Log: log, Registry: r, Version: "candidate-test-version"}), cfg
}
func TestOAMContractAndPeerIdentity(t *testing.T) {
	s, cfg := oamTestServer(t)
	smsc := diameter.PeerStatus{Name: "sms", Address: "127.0.0.6:3875", State: "open", PeerHost: "sms.example", PeerRealm: "example", PeerApps: []uint32{diameter.AppSGd}}
	peers := []diameter.PeerStatus{smsc}
	s.d.Peers = func() []diameter.PeerStatus { return peers }
	h := s.oamHandler()
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w
	}
	health := func() map[string]any {
		r := get("/api/v1/oam/health")
		d := map[string]any{}
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &d) != nil {
			t.Fatalf("health %s", r.Body.String())
		}
		return d
	}
	d := health()
	if d["status"] != "degraded" || d["s6a_connected"] != false || len(d) != 6 || d["attached_ues"] != float64(0) || d["connected_enbs"] != float64(0) || d["uptime_seconds"].(float64) < 0 {
		t.Fatalf("wrong OAM health %+v", d)
	}
	hss := diameter.PeerStatus{Name: "hss", Address: "127.0.0.5:3868", State: "open", PeerHost: "hss.example", PeerRealm: "example", PeerApps: []uint32{diameter.AppS6a}}
	bad := hss
	bad.PeerApps = []uint32{diameter.AppSGd}
	peers = append(peers, bad)
	if health()["s6a_connected"] != false {
		t.Fatal("wrong advertised application satisfies S6a")
	}
	peers[1] = hss
	if health()["s6a_connected"] != true {
		t.Fatal("HSS CER/CEA identity failed")
	}
	v := map[string]any{}
	resp := get("/api/v1/oam/version")
	if resp.Code != 200 || json.Unmarshal(resp.Body.Bytes(), &v) != nil {
		t.Fatal("version")
	}
	if len(v) != 9 || v["app_name"] != "Hyperion MME" || v["app_version"] != s.d.Version || v["mcc"] != "001" || v["mnc"] != "01" || v["mmec"] != float64(1) || v["mmegi"] != float64(2) || v["origin_host"] != "mme.example" || v["origin_realm"] != "example" {
		t.Fatalf("version mismatch: %+v", v)
	}
	for _, path := range []string{"/schemas/HealthOutputBody.json", "/schemas/VersionOutputBody.json"} {
		r := get(path)
		if r.Code != 200 || !json.Valid(r.Body.Bytes()) {
			t.Fatalf("missing schema %s", path)
		}
	}
	metrics := get("/metrics")
	m := metrics.Body.String()
	if metrics.Code != 200 || !strings.Contains(m, "# TYPE mme_ue_attached_total gauge\n") || !strings.Contains(m, "mme_s1ap_connected_enbs 0\n") || !strings.Contains(m, "hyperion_mme_enbs_connected 0\n") {
		t.Fatalf("metrics surface invalid: %s", m)
	}
	for _, path := range []string{"/", "/api/ues", "/api/config", "/api/warnings", "/api/system", "/api/session", "/readyz/serving", "/schemas/anything"} {
		if r := get(path); r.Code != 404 {
			t.Fatalf("%s reachable via OAM (%d)", path, r.Code)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/api/v1/oam/health", nil))
	if w.Code != 405 {
		t.Fatal("OAM accepts POST")
	}
	for _, address := range []string{"0.0.0.0:8085", "localhost:8085", "192.0.2.4:8085", "[::]:8085", "127.0.0.1:0", "127.0.0.1:http"} {
		if config.ValidateOAMListener(address) == nil {
			t.Fatalf("unsafe endpoint %v", address)
		}
	}
	cfg.Web.OAMListen = cfg.Web.Listen
	if cfg.Validate() == nil {
		t.Fatal("accepted shared admin/OAM address")
	}
}

// The cell broadcast control room reads GET /api/v1/enodeb; with no eNodeB
// it must still be a consistent count and a JSON array.
func TestOAMENodeBInventory(t *testing.T) {
	s, _ := oamTestServer(t)
	w := httptest.NewRecorder()
	s.oamHandler().ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/enodeb", nil))
	var inv struct {
		Count *int             `json:"count"`
		ENBs  *json.RawMessage `json:"enbs"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &inv) != nil || inv.Count == nil || *inv.Count != 0 ||
		inv.ENBs == nil || strings.TrimSpace(string(*inv.ENBs)) != "[]" {
		t.Fatalf("inventory %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	s.oamHandler().ServeHTTP(w, httptest.NewRequest("POST", "/api/v1/enodeb", nil))
	if w.Code != 405 {
		t.Fatal("OAM inventory accepts POST")
	}
}

func TestOAMSeparateListener(t *testing.T) {
	s, cfg := oamTestServer(t)
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Web.OAMListen = probe.Addr().String()
	probe.Close()
	cfg.Web.TLS = "off"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	client := http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	deadline := time.Now().Add(2 * time.Second)
	for {
		resp, err := client.Get("http://" + cfg.Web.OAMListen + "/api/v1/oam/version")
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Fatalf("version status %v", resp.StatusCode)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("OAM listener failed: %v", err)
		}
		time.Sleep(time.Millisecond * 5)
	}
	resp, err := client.Get("http://" + cfg.Web.OAMListen + "/api/config")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("admin routes reachable on OAM: %d", resp.StatusCode)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("listeners did not shut down")
	}
}
