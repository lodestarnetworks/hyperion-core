package web

import (
	"net/http/httptest"
	"testing"
	"time"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/mme"
)

func TestServingReadinessRequiresEveryPeerAndRecentConfirmedEcho(t *testing.T) {
	cfg := config.Default()
	cfg.Diameter.Peers = []config.DiameterPeer{
		{Name: "hss", Address: "127.0.0.1:3868", Realm: "test", Host: "hss.test", Applications: []string{"s6a", "s13"}},
		{Name: "smsc", Address: "127.0.0.1:3875", Realm: "test", Host: "smsc.test", Applications: []string{"sgd"}},
	}
	cfg.LCS = config.LCS{Enabled: true, SLgListen: "127.0.0.2:3868", GMLCPeerIP: "127.0.0.1", GMLCHost: "gmlc.test", GMLCRealm: "test"}
	cfg.Gateways.SGW = []config.Gateway{{Address: "127.0.0.12"}}
	now := time.Now()
	peers := []diameter.PeerStatus{
		{Name: "hss", Address: "127.0.0.1:3868", State: "open", PeerHost: "hss.test", PeerRealm: "test", PeerApps: []uint32{diameter.AppS6a, diameter.AppS13}},
		{Name: "smsc", Address: "127.0.0.1:3875", State: "open", PeerHost: "smsc.test", PeerRealm: "test", PeerApps: []uint32{diameter.AppSGd}},
		{Name: "gmlc.test", Address: "127.0.0.1", State: "open", PeerHost: "gmlc.test", PeerRealm: "test", PeerApps: []uint32{diameter.AppSLg}},
	}
	gateways := []mme.GatewayState{{Role: "sgw", Address: "127.0.0.12", Up: true, Recovery: 7, LastEchoResponse: now}}
	if !servingPathsReady(cfg, peers, gateways, now) {
		t.Fatal("complete observed path refused")
	}
	if servingPathsReady(cfg, peers[1:], gateways, now) || servingPathsReady(cfg, peers[:2], gateways, now) {
		t.Fatal("missing HSS or GMLC admitted")
	}
	for _, edit := range []func(*diameter.PeerStatus){
		func(p *diameter.PeerStatus) { p.PeerRealm = "wrong" }, func(p *diameter.PeerStatus) { p.PeerHost = "unknown" },
		func(p *diameter.PeerStatus) { p.PeerApps = []uint32{diameter.AppS6a} }, func(p *diameter.PeerStatus) { p.State = "down" },
	} {
		changed := append([]diameter.PeerStatus(nil), peers...)
		edit(&changed[0])
		if servingPathsReady(cfg, changed, gateways, now) {
			t.Fatal("unqualified actual CEA admitted")
		}
	}
	for _, stamp := range []time.Time{{}, now.Add(-time.Hour), now.Add(time.Hour)} {
		gateways[0].LastEchoResponse = stamp
		if servingPathsReady(cfg, peers, gateways, now) {
			t.Fatal("stale or missing solicited echo admitted")
		}
	}
}

func TestEmptyContextsRequiresLocalServingMode(t *testing.T) {
	s, cfg := oamTestServer(t)
	for _, tc := range []struct {
		enabled bool
		remote  string
		status  int
	}{
		{false, "127.0.0.1:1234", 404}, {true, "192.0.2.1:1234", 404}, {true, "127.0.0.1:1234", 200},
	} {
		cfg.Web.ServingReadiness = tc.enabled
		req := httptest.NewRequest("GET", "/readyz/no-active-contexts", nil)
		req.RemoteAddr = tc.remote
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		if w.Code != tc.status {
			t.Fatalf("got %d want %d", w.Code, tc.status)
		}
		if tc.status == 200 && w.Body.String() != "no active contexts\n" {
			t.Fatal("unexpected response")
		}
	}
}
