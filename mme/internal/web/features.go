package web

import (
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strconv"

	"lodestarnetworks.co.uk/mme/internal/mme"
	"lodestarnetworks.co.uk/mme/internal/pws"
)

// ---- public warnings ----

func (s *Server) warnings(w http.ResponseWriter, r *http.Request) {
	cats := make([]string, 0, len(pws.Categories))
	for c := range pws.Categories {
		cats = append(cats, c)
	}
	sort.Slice(cats, func(i, j int) bool { return pws.Categories[cats[i]] < pws.Categories[cats[j]] })
	writeJSON(w, map[string]any{"active": s.d.MME.Warnings(), "categories": cats})
}

func (s *Server) sendWarning(w http.ResponseWriter, r *http.Request) {
	var req mme.WarningRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 65536)).Decode(&req); err != nil {
		httpError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	wn, err := s.d.MME.SendWarning(req)
	if err != nil {
		httpError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	s.d.Log.Warn("public warning sent from the web UI", "category", req.Category, "user", r.Header.Get("X-Hyperion-User"),
		"message_id", wn.MessageID, "serial", wn.SerialNumber)
	writeJSON(w, wn)
}

func (s *Server) stopWarning(w http.ResponseWriter, r *http.Request) {
	id, err1 := strconv.ParseUint(r.PathValue("id"), 10, 16)
	sn, err2 := strconv.ParseUint(r.PathValue("serial"), 10, 16)
	if err1 != nil || err2 != nil {
		httpError(w, http.StatusBadRequest, "message id and serial number must be numbers")
		return
	}
	if err := s.d.MME.StopWarning(uint16(id), uint16(sn)); err != nil {
		httpError(w, http.StatusNotFound, err.Error())
		return
	}
	s.d.Log.Info("public warning stopped from the web UI", "message_id", id, "serial", sn, "user", r.Header.Get("X-Hyperion-User"))
	writeJSON(w, map[string]bool{"ok": true})
}
