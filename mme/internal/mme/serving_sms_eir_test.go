package mme

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/metrics"
	"lodestarnetworks.co.uk/mme/internal/nas"
	"lodestarnetworks.co.uk/mme/internal/sms"
)

func servingPolicyUE(t *testing.T) *UE {
	t.Helper()
	cfg := config.Default()
	m, err := New(cfg, &config.Resolved{OriginRealm: "test"}, metrics.NewRegistry(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	m.ctx = context.Background()
	return &UE{m: m, op: m.ops[0], IMSI: "001010000000001", IMEISV: "4901542032375101"}
}

type smsTestHSS struct {
	S6a
	flags      uint32
	registered bool
	err        error
}

func (h *smsTestHSS) UpdateLocation(_ context.Context, _ string, _ ident.PLMN, flags uint32, _ string, _ diameter.Destination) (*diameter.Subscription, error) {
	h.flags = flags
	return &diameter.Subscription{SMSRegistered: h.registered}, h.err
}

func TestEPSOnlySMSRegistration(t *testing.T) {
	u := servingPolicyUE(t)
	h := &smsTestHSS{registered: true}
	u.m.SetS6a(h)
	u.m.cfg.SMS.Mode = "sgd"
	if err := u.updateLocation(true, false); err != nil || h.flags != 34 || u.smsReg {
		t.Fatalf("legacy attach: %v flags %d SMS %v", err, h.flags, u.smsReg)
	}
	flags := uint32(2)
	u.m.cfg.Diameter.ULRFlags = &flags
	u.m.cfg.SMS.SubscribeEPSOnlyAttach = true
	if err := u.updateLocation(true, false); err != nil || h.flags != 130 || !u.smsReg {
		t.Fatalf("EPS-only attach: %v flags %d SMS %v", err, h.flags, u.smsReg)
	}
	h.registered = false
	if err := u.updateLocation(false, false); err != nil || u.smsReg {
		t.Fatal("negative ULA kept registration")
	}
	if ok, _, _ := u.combinedUpdate(false); ok {
		t.Fatal("combined TAU accepted SMS without confirmation")
	}
	h.err = errors.New("offline")
	u.smsReg = true
	if err := u.updateLocation(false, false); err == nil || u.smsReg {
		t.Fatal("failed ULR kept registration")
	}
	h.err = nil
	h.registered = true
	if err := u.updateLocation(true, true); err != nil || u.smsReg || h.flags != 2 {
		t.Fatal("emergency attach gained EPS-only registration")
	}
	u.smsReg = true
	u.smsDetached()
	if u.smsReg {
		t.Fatal("detach before first SMS kept registration")
	}
}

type eirFixture struct {
	code     uint32
	imei, sv string
	err      error
	timeout  time.Duration
}

func (f *eirFixture) MEIdentityCheck(ctx context.Context, imei, sv, imsi string, dst diameter.Destination) (uint32, error) {
	end, _ := ctx.Deadline()
	f.imei, f.sv, f.timeout = imei, sv, time.Until(end)
	return f.code, f.err
}
func TestServingEIRPoliciesAndLookup(t *testing.T) {
	u := servingPolicyUE(t)
	cfg := &u.m.cfg.EIR
	cfg.Enabled = true
	p := &eirFixture{code: diameter.EquipmentBlacklisted}
	u.m.SetS13(p)
	if err := u.checkEquipment(); err == nil || p.imei != "49015420323751" {
		t.Fatal("legacy blacklisted decision or identity changed")
	}
	cfg.BlacklistPolicy = "allow"
	cfg.IncludeIMEICheckDigit = true
	cfg.TimeoutMs = 2000
	if err := u.checkEquipment(); err != nil || p.imei != "490154203237518" || p.sv != "01" || p.timeout <= time.Second || p.timeout > 2*time.Second {
		t.Fatalf("serving lookup %v %+v", err, p)
	}
	cfg.WhitelistPolicy = "reject"
	p.code = diameter.EquipmentWhitelisted
	if err := u.checkEquipment(); err == nil {
		t.Fatal("explicit white decision lost")
	}
	p.code = diameter.EquipmentGreylisted
	cfg.RejectGreylisted = true
	if err := u.checkEquipment(); err == nil {
		t.Fatal("legacy grey decision lost")
	}
	cfg.GreylistPolicy = "allow"
	if err := u.checkEquipment(); err != nil {
		t.Fatal(err)
	}
	cfg.OnError = "reject"
	p.code = 99
	if err := u.checkEquipment(); err == nil {
		t.Fatal("invalid equipment status allowed")
	}
	cfg.OnError = "allow"
	p.err = errors.New("peer offline")
	if err := u.checkEquipment(); err != nil {
		t.Fatal("unavailable and blacklist policies conflated")
	}
}

func TestServingEMMInformationAndSMSAddresses(t *testing.T) {
	u := servingPolicyUE(t)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if m := u.buildEMMInformation(now); m.Get(nas.FLocalTZ) == nil || m.Get(nas.FUTCAndTZ) == nil || m.Get(nas.FDST) == nil || u.m.cfg.NAS.EMMInformationAfterTAU {
		t.Fatal("legacy network time or TAU policy changed")
	}
	u.m.cfg.NAS.NITZEnabled = false
	m := u.buildEMMInformation(now)
	if m.Get(nas.FLocalTZ) != nil || m.Get(nas.FUTCAndTZ) != nil || m.Get(nas.FDST) != nil || m.Get(nas.FShortName) == nil || m.Get(nas.FFullName) == nil {
		t.Fatal("network-name-only EMM information")
	}
	u.op.cfg.ShortName, u.op.cfg.FullName = "", ""
	if u.buildEMMInformation(now) != nil {
		t.Fatal("empty EMM information")
	}
	u.m.cfg.SMS.MMENumber = "11111"
	rp := &sms.RP{DA: sms.Address("12345"), UserData: []byte{1}}
	if got := u.moServiceCentre(rp); !bytes.Equal(got, []byte{0x21, 0x43, 0xf5}) {
		t.Fatal("legacy UE-provided SC changed")
	}
	u.m.cfg.SMS.ServiceCentreAddress = "67890"
	if got := u.moServiceCentre(rp); !bytes.Equal(got, []byte{0x76, 0x98, 0xf0}) {
		t.Fatalf("configured SC %x", got)
	}
	rp.DA = nil
	if u.moServiceCentre(rp) != nil {
		t.Fatal("empty RP destination accepted under configured SC")
	}
}

func TestServingAlertRetryAndDetach(t *testing.T) {
	u := servingPolicyUE(t)
	u.smsReg = true
	a := &evSCAlertResult{err: errors.New("no ALA")}
	u.smsSt().centreAlert = a
	u.onSCAlertResult(a)
	if !u.sms.mnrf || u.sms.centreAlert != nil {
		t.Fatal("failed ALA lost deferred retry")
	}
	u.sms.centreAlert = a
	u.smsDetached()
	u.onSCAlertResult(a)
	if u.sms.mnrf || u.smsReg {
		t.Fatal("stale ALA rearmed a detached UE")
	}
}
