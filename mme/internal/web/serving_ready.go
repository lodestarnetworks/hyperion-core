package web

import (
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/mme"
)

// Return only an aggregate response. The admission publisher checks the PID's
// listeners and service sockets separately, alongside the existing gateway fleet.
func (s *Server) localServingRequest(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	return s.d.MME.Config().Web.ServingReadiness && err == nil && net.ParseIP(host).IsLoopback()
}

func (s *Server) emptyContexts(w http.ResponseWriter, r *http.Request) {
	if !s.localServingRequest(r) {
		http.NotFound(w, r)
		return
	}
	if !s.d.MME.NoActiveContexts() {
		http.Error(w, "contexts present", http.StatusConflict)
		return
	}
	w.Write([]byte("no active contexts\n"))
}

func (s *Server) servingReady(w http.ResponseWriter, r *http.Request) {
	if !s.localServingRequest(r) {
		http.NotFound(w, r)
		return
	}
	ok, _ := s.d.MME.Ready()
	if !ok || s.d.Peers == nil || !servingPathsReady(s.d.MME.Config(), s.d.Peers(), s.d.MME.GatewayStatus(), time.Now()) {
		http.Error(w, "not ready", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte("serving ready\n"))
}

func servingPathsReady(cfg *config.Config, peers []diameter.PeerStatus, gateways []mme.GatewayState, now time.Time) bool {
	expected := append([]config.DiameterPeer(nil), cfg.Diameter.Peers...)
	if cfg.LCS.SLgListen != "" {
		expected = append(expected, config.DiameterPeer{Name: cfg.LCS.GMLCHost, Host: cfg.LCS.GMLCHost, Address: cfg.LCS.GMLCPeerIP, Realm: cfg.LCS.GMLCRealm, Applications: []string{"slg"}})
	}
	if len(peers) != len(expected) || len(expected) == 0 || len(cfg.Gateways.SGW) == 0 {
		return false
	}
	for _, want := range expected {
		found := slices.IndexFunc(peers, func(p diameter.PeerStatus) bool {
			return p.Name == want.Name && p.Address == want.Address && p.State == "open" && strings.EqualFold(p.PeerHost, want.Host) && strings.EqualFold(p.PeerRealm, want.Realm)
		})
		if found < 0 {
			return false
		}
		for _, a := range want.Applications {
			code, ok := config.DiameterApps[strings.ToLower(a)]
			if !ok || !slices.Contains(peers[found].PeerApps, code) {
				return false
			}
		}
	}
	limit := time.Duration(cfg.Gateways.EchoIntervalSec)*time.Second + time.Duration(cfg.Gateways.N3+1)*time.Duration(cfg.Gateways.T3Ms)*time.Millisecond + 2*time.Second
	for _, want := range cfg.Gateways.SGW {
		if !slices.ContainsFunc(gateways, func(g mme.GatewayState) bool {
			age := now.Sub(g.LastEchoResponse)
			return g.Role == "sgw" && g.Address == want.Address && g.Up && g.Recovery >= 0 && !g.LastEchoResponse.IsZero() && age >= 0 && age <= limit
		}) {
			return false
		}
	}
	return true
}
