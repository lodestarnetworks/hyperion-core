package web

import (
	"embed"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"lodestarnetworks.co.uk/mme/internal/diameter"
)

//go:embed oam_schemas/*.json
var oamSchemas embed.FS

func (s *Server) hssConnected() bool {
	if s.d.Peers == nil {
		return false
	}
	live := s.d.Peers()
	for _, want := range s.d.MME.Config().Diameter.Peers {
		if len(want.Applications) > 0 && !slices.ContainsFunc(want.Applications, func(app string) bool { return strings.EqualFold(app, "s6a") }) {
			continue
		}
		for _, p := range live {
			if p.Name == want.Name && p.Address == want.Address && p.State == "open" && p.PeerHost != "" &&
				(want.Host == "" || strings.EqualFold(want.Host, p.PeerHost)) && (want.Realm == "" || strings.EqualFold(want.Realm, p.PeerRealm)) &&
				slices.Contains(p.PeerApps, diameter.AppS6a) {
				return true
			}
		}
	}
	return false
}

// The OAM listener has its own route table. Only aggregate, read-only
// monitoring data belongs on the NOC reverse proxy.
func (s *Server) oamHandler() http.Handler {
	mux := http.NewServeMux()
	cfg := s.d.MME.Config()
	schemaBase := "http://" + cfg.Web.OAMListen + "/schemas/"
	mux.HandleFunc("GET /api/v1/oam/health", func(w http.ResponseWriter, r *http.Request) {
		st := s.d.MME.Stats()
		connected := s.hssConnected()
		status := "ok"
		if ok, _ := s.d.MME.Ready(); !ok || !connected {
			status = "degraded"
		}
		writeJSON(w, map[string]any{"$schema": schemaBase + "HealthOutputBody.json", "status": status,
			"uptime_seconds": time.Since(st.StartedAt).Seconds(), "attached_ues": st.Registered, "connected_enbs": st.ENBs, "s6a_connected": connected})
	})
	mux.HandleFunc("GET /api/v1/oam/version", func(w http.ResponseWriter, r *http.Request) {
		res := s.d.MME.Resolved()
		home := cfg.Operators[0]
		writeJSON(w, map[string]any{"$schema": schemaBase + "VersionOutputBody.json", "app_name": "Hyperion MME", "app_version": s.d.Version,
			"origin_host": res.OriginHost, "origin_realm": res.OriginRealm, "mcc": home.MCC, "mnc": home.MNC, "mmegi": cfg.MME.GroupID, "mmec": cfg.MME.Code})
	})
	// Connected eNodeBs and their tracking areas, in the VectorCore inventory
	// format the cell broadcast control room reads.
	mux.HandleFunc("GET /api/v1/enodeb", func(w http.ResponseWriter, r *http.Request) {
		enbs := s.d.MME.ENBInventory()
		writeJSON(w, map[string]any{"count": len(enbs), "enbs": enbs})
	})
	for _, name := range []string{"HealthOutputBody.json", "VersionOutputBody.json"} {
		mux.HandleFunc("GET /schemas/"+name, func(w http.ResponseWriter, r *http.Request) {
			body, err := oamSchemas.ReadFile("oam_schemas/" + name)
			if err != nil {
				http.Error(w, "schema unavailable", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		})
	}
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		s.d.Registry.Render(w)
		st := s.d.MME.Stats()
		fmt.Fprintf(w, "# HELP mme_s1ap_connected_enbs Number of eNodeBs with an active S1 connection.\n# TYPE mme_s1ap_connected_enbs gauge\nmme_s1ap_connected_enbs %d\n", st.ENBs)
		fmt.Fprintf(w, "# HELP mme_ue_attached_total Number of currently attached UEs.\n# TYPE mme_ue_attached_total gauge\nmme_ue_attached_total %d\n", st.Registered)
	})
	return securityHeaders(mux)
}
