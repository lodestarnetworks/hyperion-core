package mme

import (
	"bytes"
	"io"
	"log/slog"
	"testing"
	"time"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/metrics"
	"lodestarnetworks.co.uk/mme/internal/nas"
)

// The network name sent in EMM INFORMATION belongs to the PLMN the UE is
// registered through, not to the operator that issued the SIM.
func TestNetworkNameFollowsServingPLMN(t *testing.T) {
	cfg := config.Default()
	cfg.Operators[0].FullName, cfg.Operators[0].ShortName = "Alpha Mobile", "Alpha"
	cfg.Operators = append(cfg.Operators, config.Operator{Name: "Beta", MCC: "001", MNC: "02", TACs: []string{"1-100"},
		FullName: "Beta Network", ShortName: "Beta"})
	m, err := New(cfg, &config.Resolved{OriginRealm: "test"}, metrics.NewRegistry(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	alpha, beta := m.ops[0], m.ops[1]
	u := &UE{m: m, op: alpha, IMSI: "001010000000001", tai: ident.TAI{PLMN: beta.plmn, TAC: 7}}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	full := func() []byte { return u.buildEMMInformation(now).Get(nas.FFullName) }
	if !bytes.Equal(full(), nas.EncodeNetworkName("Beta Network")) {
		t.Fatal("an Alpha SIM on Beta's PLMN should be shown Beta's name")
	}
	if !u.nameChanged() {
		t.Fatal("no name sent yet, so a TAU should send one")
	}
	u.namedBy = beta
	if u.nameChanged() {
		t.Fatal("same serving network, nothing to resend")
	}
	u.tai.PLMN = alpha.plmn
	if !bytes.Equal(full(), nas.EncodeNetworkName("Alpha Mobile")) || !u.nameChanged() {
		t.Fatal("moving to Alpha's PLMN should switch to, and resend, Alpha's name")
	}
	// A serving PLMN without names falls back to the subscriber's operator.
	u.tai.PLMN = beta.plmn
	beta.cfg.FullName, beta.cfg.ShortName = "", ""
	if !bytes.Equal(full(), nas.EncodeNetworkName("Alpha Mobile")) {
		t.Fatal("unnamed serving PLMN should fall back to the home operator's name")
	}
}
