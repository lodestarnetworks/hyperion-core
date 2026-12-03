package s1ap

import (
	"bytes"
	"encoding/hex"
	"testing"

	"lodestarnetworks.co.uk/mme/internal/ident"
)

func h(s string) []byte { b, _ := hex.DecodeString(s); return b }

func TestKnownIEEncodings(t *testing.T) {
	plmn := ident.MustPLMN("208", "93")
	cases := []struct {
		name string
		got  []byte
		want string
	}{
		{"TAI", EncTAI(ident.TAI{PLMN: plmn, TAC: 1}), "0002f8390001"},
		{"ECGI", EncECGI(ident.ECGI{PLMN: plmn, ECI: 0x101}), "0002f83900001010"},
		{"UEAMBR", EncUEAMBR(1000000000, 1000000000), "183b9aca00603b9aca00"},
		{"UESecCaps", EncUESecCaps(UESecCaps{EEA: 0xc000, EIA: 0xc000}), "18000c0000"},
		{"GlobalENBID", EncGlobalENBID(GlobalENBID{PLMN: plmn, ID: 1}), "0002f83900000010"},
		{"SupportedTAs", EncSupportedTAs([]SupportedTA{{TAC: 1, PLMNs: []ident.PLMN{plmn}}}), "0000004002f839"},
		{"MMEUEID", EncMMEUEID(1), "0001"},
		{"MMEUEID4", EncMMEUEID(0x01000001), "c001000001"},
		{"ENBUEID", EncENBUEID(1), "0001"},
		{"CauseUserInactivity", EncCause(Cause{CauseRadioNetwork, RNUserInactivity}), "0280"},
		{"CauseNASNormal", EncCause(Cause{CauseNAS, NASNormalRelease}), "20"},
		{"CauseNASDetach", EncCause(Cause{CauseNAS, NASDetach}), "24"},
		{"ERABItem", encERAB(KindSetupCtxtReq, &ERAB{ID: 5, QoS: &QoS{QCI: 9, PL: 15}, Addr: []byte{192, 168, 0, 1}, TEID: 1, NAS: []byte{0x27}}),
			"450009" + "3c" + "0f80c0a80001" + "00000001" + "0127"},
		{"RRCCauseMOSignalling", EncRRCCause(RRCMOSignalling), "30"},
	}
	for _, c := range cases {
		if hex.EncodeToString(c.got) != c.want {
			t.Errorf("%s: got %x want %s", c.name, c.got, c.want)
		}
	}
}

func TestPDURoundTrip(t *testing.T) {
	plmn := ident.MustPLMN("001", "01")
	req := S1SetupRequest(GlobalENBID{PLMN: plmn, ID: 0x101}, "hyperion-enb-1",
		[]SupportedTA{{TAC: 7, PLMNs: []ident.PLMN{plmn}}}, 2)
	b := req.Encode()
	if !bytes.HasPrefix(b, h("0011")) {
		t.Fatalf("bad header %x", b[:4])
	}
	p, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	if p.Type != Initiating || p.Code != ProcS1Setup || len(p.IEs) != 4 {
		t.Fatalf("decoded %+v", p)
	}
	id, err := DecGlobalENBID(p.Get(IDGlobalENBID))
	if err != nil || id.ID != 0x101 || id.PLMN != plmn {
		t.Fatalf("enb id %+v %v", id, err)
	}
	name, err := DecName(p.Get(IDENBname))
	if err != nil || name != "hyperion-enb-1" {
		t.Fatalf("name %q %v", name, err)
	}
	tas, err := DecSupportedTAs(p.Get(IDSupportedTAs))
	if err != nil || len(tas) != 1 || tas[0].TAC != 7 || tas[0].PLMNs[0] != plmn {
		t.Fatalf("tas %+v %v", tas, err)
	}

	served := []ServedGUMMEI{{PLMNs: []ident.PLMN{plmn, ident.MustPLMN("234", "15")}, MMEGIs: []uint16{0x8001}, MMECs: []uint8{1}}}
	resp := S1SetupResponse("hyperion-mme", served, 255).Encode()
	if !bytes.HasPrefix(resp, h("2011")) {
		t.Fatalf("bad response header %x", resp[:2])
	}
	rp, err := Decode(resp)
	if err != nil {
		t.Fatal(err)
	}
	sg, err := DecServedGUMMEIs(rp.Get(IDServedGUMMEIs))
	if err != nil || len(sg) != 1 || len(sg[0].PLMNs) != 2 || sg[0].MMEGIs[0] != 0x8001 || sg[0].MMECs[0] != 1 {
		t.Fatalf("served %+v %v", sg, err)
	}
}

func TestICSRoundTrip(t *testing.T) {
	plmn := ident.MustPLMN("001", "01")
	key := bytes.Repeat([]byte{0xab}, 32)
	erabs := []ERAB{{ID: 5, QoS: &QoS{QCI: 9, PL: 8, PVI: true}, Addr: []byte{10, 0, 0, 2}, TEID: 0x11223344, NAS: h("27aabbccdd")},
		{ID: 6, QoS: &QoS{QCI: 1, PL: 2, PCI: true, GBR: &GBR{MBRDL: 128000, MBRUL: 128000, GBRDL: 64000, GBRUL: 64000}}, Addr: []byte{10, 0, 0, 2}, TEID: 9}}
	p := InitialContextSetupRequest(ICSRequest{MMEUEID: 77, ENBUEID: 3, AMBRDL: 2e8, AMBRUL: 1e8, ERABs: erabs,
		SecCaps: UESecCaps{EEA: 0xe000, EIA: 0xe000}, KeNB: key, ServingPLMN: &plmn, RadioCapability: h("0102")})
	d, err := Decode(p.Encode())
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecERABList(d.Get(IDERABToBeSetupListCtxtSUReq), KindSetupCtxtReq)
	if err != nil || len(got) != 2 {
		t.Fatalf("erabs %v %v", got, err)
	}
	if got[0].TEID != 0x11223344 || !bytes.Equal(got[0].NAS, erabs[0].NAS) || got[0].QoS.PL != 8 || !got[0].QoS.PVI {
		t.Fatalf("erab0 %+v %+v", got[0], got[0].QoS)
	}
	if got[1].QoS.GBR == nil || got[1].QoS.GBR.GBRDL != 64000 || !got[1].QoS.PCI || got[1].NAS != nil {
		t.Fatalf("erab1 %+v", got[1].QoS)
	}
	k, err := DecSecurityKey(d.Get(IDSecurityKey))
	if err != nil || !bytes.Equal(k, key) {
		t.Fatalf("key %x %v", k, err)
	}
	dl, ul, err := DecUEAMBR(d.Get(IDUEAggregateMaximumBitrate))
	if err != nil || dl != 2e8 || ul != 1e8 {
		t.Fatalf("ambr %d %d %v", dl, ul, err)
	}
	if m, ok := d.MMEUEID(); !ok || m != 77 {
		t.Fatal("mme id")
	}
}

func TestPagingAndRelease(t *testing.T) {
	plmn := ident.MustPLMN("001", "01")
	drx := uint8(2)
	p := Paging(123, STMSI{MMEC: 1, MTMSI: 0xc0ffee01}, "", false, []ident.TAI{{PLMN: plmn, TAC: 1}, {PLMN: plmn, TAC: 2}}, &drx, nil)
	d, err := Decode(p.Encode())
	if err != nil {
		t.Fatal(err)
	}
	s, imsi, err := DecUEPagingID(d.Get(IDUEPagingID))
	if err != nil || s == nil || s.MTMSI != 0xc0ffee01 || imsi != "" {
		t.Fatalf("paging id %+v %v", s, err)
	}
	tais, err := DecTAIList(d.Get(IDTAIList))
	if err != nil || len(tais) != 2 || tais[1].TAC != 2 {
		t.Fatalf("tais %+v %v", tais, err)
	}
	enb := uint32(4)
	rc, err := Decode(UEContextReleaseCommand(9, &enb, Cause{CauseNAS, NASDetach}).Encode())
	if err != nil {
		t.Fatal(err)
	}
	m, e, has, err := DecUES1APIDs(rc.Get(IDUES1APIDs))
	if err != nil || m != 9 || e != 4 || !has {
		t.Fatalf("ids %d %d %v %v", m, e, has, err)
	}
	all, conns, err := DecResetType(EncResetType(nil))
	if err != nil || !all || conns != nil {
		t.Fatal("reset all")
	}
	mm := uint32(5)
	all, conns, err = DecResetType(EncResetType([]UEConn{{MMEUEID: &mm}}))
	if err != nil || all || len(conns) != 1 || *conns[0].MMEUEID != 5 || conns[0].ENBUEID != nil {
		t.Fatalf("reset partial %v %v", conns, err)
	}
}

func TestHandoverIEs(t *testing.T) {
	plmn := ident.MustPLMN("001", "01")
	tgt := TargetENB{ENB: GlobalENBID{PLMN: plmn, Kind: 3, ID: 0x1abcd}, TAI: ident.TAI{PLMN: plmn, TAC: 9}}
	got, err := DecTargetENB(EncTargetENB(tgt))
	if err != nil || got != tgt {
		t.Fatalf("target %+v %v", got, err)
	}
	adm := []ERAB{{ID: 5, Addr: []byte{1, 2, 3, 4}, TEID: 7, DLAddr: []byte{1, 2, 3, 4}, DLTEID: 8}}
	back, err := DecERABList(EncERABList(IDERABAdmittedItem, Ignore, KindAdmitted, adm), KindAdmitted)
	if err != nil || back[0].DLTEID != 8 || back[0].ULAddr != nil {
		t.Fatalf("admitted %+v %v", back, err)
	}
	nh := bytes.Repeat([]byte{0x5a}, 32)
	ncc, nh2, err := DecSecurityContext(EncSecurityContext(3, nh))
	if err != nil || ncc != 3 || !bytes.Equal(nh, nh2) {
		t.Fatal("security context")
	}
}

func TestTargetNGRANRoundTrip(t *testing.T) {
	plmn := ident.MustPLMN("001", "01")
	in := TargetNGRAN{PLMN: plmn, GNBID: 0x2abcd, GNBBits: 22, TAIPLMN: plmn, TAC: 0x0000c9}
	e, g, err := DecTargetID(EncTargetNGRAN(in))
	if err != nil || e != nil || g == nil || g.GNBID != in.GNBID || g.GNBBits != 22 || g.TAC != 0xc9 || g.TAIPLMN != plmn {
		t.Fatalf("gNB target: %+v %v", g, err)
	}
	enb := TargetENB{ENB: GlobalENBID{PLMN: plmn, ID: 0x1001}, TAI: ident.TAI{PLMN: plmn, TAC: 7}}
	if e, g, err := DecTargetID(EncTargetENB(enb)); err != nil || g != nil || e == nil || *e != enb {
		t.Fatalf("eNB target: %+v %v", e, err)
	}
}

func TestExtendedUEAMBRAndRATUsage(t *testing.T) {
	dl, ul, err := DecUEAMBR(EncUEAMBR(20_000_000_000, 2_000_000_000))
	if err != nil || dl != 20_000_000_000 || ul != 2_000_000_000 {
		t.Fatalf("extended UE-AMBR: %d %d %v", dl, ul, err)
	}
	if b := EncUEAMBR(100_000_000, 50_000_000); b[0]&0x40 != 0 {
		t.Fatalf("extension present for a normal rate: %x", b)
	}
	in := []RATUsage{{ERABID: 5, Periods: []RATUsagePeriod{{Start: 1, End: 2, UL: 1 << 40, DL: 1<<64 - 1}}},
		{ERABID: 6, Unlicensed: true, Periods: []RATUsagePeriod{{Start: 3, End: 4}, {Start: 4, End: 5, DL: 9}}}}
	out, err := DecSecondaryRATUsage(EncSecondaryRATUsage(in))
	if err != nil || len(out) != 2 || out[0].Periods[0].DL != 1<<64-1 || out[0].Periods[0].UL != 1<<40 ||
		!out[1].Unlicensed || len(out[1].Periods) != 2 || out[1].Periods[1].DL != 9 {
		t.Fatalf("usage round trip: %+v %v", out, err)
	}
}
