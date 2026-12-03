package web

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/metrics"
	"lodestarnetworks.co.uk/mme/internal/mme"
)

func TestExerciseProfileCannotBeChangedByWebConfig(t *testing.T) {
	for _, guard := range []bool{true, false} {
		cfg := config.Default()
		if guard {
			cfg.PWS = config.PWS{SBcEnabled: true, SBcAddress: "127.0.0.2", SBcAllowedPeers: []string{"127.0.0.1"}, ExerciseOnly: true}
		}
		reg := metrics.NewRegistry()
		log := slog.New(slog.NewTextHandler(io.Discard, nil))
		m, err := mme.New(cfg, &config.Resolved{}, reg, log)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "config.json")
		s := New(Deps{ConfigPath: path, MME: m, Registry: reg, Log: log})
		candidate := cfg.Clone()
		candidate.PWS.ExerciseOnly = false
		b, err := json.Marshal(candidate)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		s.putConfig(w, httptest.NewRequest(http.MethodPut, "/api/config", bytes.NewReader(b)))
		if guard {
			if w.Code != http.StatusForbidden {
				t.Fatalf("guarded request %d: %s", w.Code, w.Body.String())
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("guarded config persisted: %v", err)
			}
		} else if w.Code != http.StatusOK {
			t.Fatalf("lab config rejected %d: %s", w.Code, w.Body.String())
		}
	}
}
