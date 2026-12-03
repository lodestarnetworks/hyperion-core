package mme

import (
	"io"
	"log/slog"
	"testing"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/metrics"
	"lodestarnetworks.co.uk/mme/internal/nas"
)

func TestAttachRateLimitAndBackoff(t *testing.T) {
	cfg := config.Default()
	cfg.MME.MaxAttachRate = 5
	m, err := New(cfg, &config.Resolved{}, metrics.NewRegistry(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	admitted := 0
	for i := 0; i < 20; i++ {
		if m.admitAttach() {
			admitted++
		}
	}
	if admitted < 5 || admitted > 6 {
		t.Fatalf("admitted %d of a burst of 20 at 5/s", admitted)
	}
	if !m.rateOverloaded() || m.rateOverloaded() {
		t.Fatal("throttling should be reported once")
	}
	for i := 0; i < 50; i++ {
		b := m.backoff()
		d := nas.DecodeGPRSTimer(b[0])
		if d.Minutes() < 12 || d.Minutes() > 36 {
			t.Fatalf("back-off %v outside 15-30 minutes", d)
		}
	}
}
