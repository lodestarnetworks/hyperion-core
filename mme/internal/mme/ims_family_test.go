package mme

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/nas"
)

func TestIMSFamilyAdmission(t *testing.T) {
	// A valid production policy must live beneath non-writable root-owned dirs.
	// The qualification runner supplies a private tmpfs mounted at /run.
	if os.Getenv("MME_PRIVATE_TEST_RUN") != "1" {
		t.Skip("requires private root-owned /run")
	}
	dir, err := os.MkdirTemp("/run", "mme-ims-gate-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "policy.json")
	cfg := config.Default()
	cfg.NAS.IMSIPv6PolicyFile = path
	home := ident.MustPLMN("001", "01")
	u := UE{m: &MME{cfg: cfg}, op: &operator{plmn: home}, IMSI: "001010000000214", tai: ident.TAI{PLMN: home}}
	sub := diameter.APNConfig{QCI: 5, PDNType: diameter.PDNTypeIPv6}
	discovery := []byte{128, 0, 1, 0}
	check := func(want bool) {
		t.Helper()
		if got := u.admitIMSIPv6("ims", &sub, nas.PDNIPv6, discovery, false); got != want {
			t.Fatalf("admitted = %v want %v", got, want)
		}
	}
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0640); err != nil {
			t.Fatal(err)
		}
	}
	check(false)
	write(`{"version":1,"mode":"hss"}`)
	check(true)
	write(`{"version":1,"mode":"cohort","imsis":["001010000000215"]}`)
	check(false)
	write(`{"version":1,"mode":"cohort","imsis":["001010000000214"]}`)
	check(true)
	for _, pco := range [][]byte{nil, {128, 0, 1, 0, 0}, {128, 0, 1, 0, 0, 1, 0}, {128, 0, 1, 1, 0}} {
		if u.admitIMSIPv6("ims", &sub, nas.PDNIPv6, pco, false) {
			t.Fatalf("accepted unsuitable PCO %x", pco)
		}
	}
	if u.admitIMSIPv6("internet", &sub, nas.PDNIPv6, discovery, false) ||
		u.admitIMSIPv6("ims", &sub, nas.PDNIPv4v6, discovery, false) ||
		u.admitIMSIPv6("ims", &sub, nas.PDNIPv6, discovery, true) {
		t.Fatal("ungoverned PDN admitted")
	}
	u.tai.PLMN = ident.MustPLMN("002", "02")
	check(false)
	u.tai.PLMN = home
	write(`{"version":1,"mode":"hss","mode":"cohort"}`)
	check(false)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	check(false)
}

func TestAssignedIMSFamilyAndVoiceBearer(t *testing.T) {
	v4, v6 := net.ParseIP("192.0.2.4").To4(), net.ParseIP("2001:db8:f::1").To16()
	for _, tc := range []struct {
		family, request uint8
		ipv4, ipv6      net.IP
		prefix          uint8
		grant, want     bool
	}{
		{1, 1, v4, nil, 0, false, true}, {1, 3, v4, nil, 0, true, true},
		{2, 2, nil, v6, 64, true, true}, {2, 3, nil, v6, 64, true, false}, {3, 3, v4, v6, 64, true, true},
		{3, 3, v4, v6, 64, false, false}, {2, 2, nil, v6, 48, true, false}, {2, 2, nil, net.IPv6zero, 64, true, false},
		{1, 1, net.IPv4zero, nil, 0, false, false}, {3, 1, v4, v6, 64, true, false},
	} {
		paa := gtpv2.PAA{Type: tc.family, IPv4: tc.ipv4, IPv6: tc.ipv6, PrefixLen: tc.prefix}
		if got := validIMSAllocation(tc.request, paa, tc.grant); got != tc.want {
			t.Fatalf("allocation %+v request %d grant %v: %v", paa, tc.request, tc.grant, got)
		}
	}
	p := &PDN{APN: "ims", EBI: 5, Type: gtpv2.PDNIPv6, IPv6: v6, Prefix: 64, IMSIPv6Allowed: true,
		Bearers: map[uint8]*Bearer{5: {QoS: gtpv2.BearerQoS{QCI: 5}}}}
	if !allowsVoiceBearer(p, 1) || allowsVoiceBearer(p, 2) {
		t.Fatal("wrong voice/video authorization")
	}
	p.IMSIPv6Allowed = false
	if allowsVoiceBearer(p, 1) {
		t.Fatal("unqualified IPv6 PDN received a voice bearer")
	}
}

func TestIMSPCSCFMatchesAllocatedFamily(t *testing.T) {
	cfg := config.Default()
	cfg.NAS.IMSIPv6PolicyFile = "/run/hyperion-ims6-admission/policy.json"
	u := &UE{m: &MME{cfg: cfg}, op: &operator{pcscf: []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")}}}
	request := &nas.PCO{}
	request.Add(nas.PCOPCSCFv4, nil)
	request.Add(nas.PCOPCSCFv6, nil)
	supplied := &nas.PCO{}
	supplied.Add(nas.PCOPCSCFv6, net.ParseIP("2001:db8::2").To16())
	for _, tc := range []struct {
		kind          uint8
		allow, v4, v6 bool
	}{{1, false, true, false}, {1, true, true, false}, {2, true, false, true}, {3, true, true, true}} {
		pdn := &PDN{APN: "ims", Type: tc.kind, IMSIPv6Allowed: tc.allow, PCO: supplied.Encode()}
		response, err := nas.ParsePCO(u.pcoForUE(pdn, request.Encode()))
		if err != nil || response.Has(nas.PCOPCSCFv4) != tc.v4 || response.Has(nas.PCOPCSCFv6) != tc.v6 {
			t.Fatalf("P-CSCF family %d: %v %v", tc.kind, response, err)
		}
	}
}
