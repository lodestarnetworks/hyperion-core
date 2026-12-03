package nas

import (
	"bytes"
	"encoding/hex"
	"net"
	"testing"
	"time"

	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/sec"
)

func h(s string) []byte { b, _ := hex.DecodeString(s); return b }

func TestDecodeAttachRequest(t *testing.T) {
	b := h("074171" + "08" + "2980390000000010" + "02e0e0" + "0005" + "0201d011d1" + "5c0a00" + "3103e5e034" + "91")
	m, err := Decode(b, false)
	if err != nil {
		t.Fatal(err)
	}
	if at, _ := m.U8(FAttachType); at != 1 {
		t.Fatalf("attach type %d", at)
	}
	if ksi, _ := m.U8(FNASKSI); ksi != 7 {
		t.Fatalf("ksi %d", ksi)
	}
	id, err := DecodeEPSMobileID(m.Get(FEPSMobileID))
	if err != nil || id.Type != IDIMSI || id.Digits != "208930000000001" {
		t.Fatalf("identity %+v %v", id, err)
	}
	if !bytes.Equal(m.Get(FUENetCap), h("e0e0")) {
		t.Fatalf("uenetcap %x", m.Get(FUENetCap))
	}
	esm, err := Decode(m.Get(FESMContainer), false)
	if err != nil || esm.Type != PDNConnectivityReq || esm.PTI != 1 {
		t.Fatalf("esm %+v %v", esm, err)
	}
	if rt, _ := esm.U8(FRequestType); rt != 1 {
		t.Fatal("request type")
	}
	if pt, _ := esm.U8(FPDNType); pt != 1 {
		t.Fatal("pdn type")
	}
	if f, _ := esm.U8(FESMInfoFlag); f != 1 {
		t.Fatal("esm info flag")
	}
	if !bytes.Equal(m.Get(FDRX), h("0a00")) || !bytes.Equal(m.Get(FMSNetCap), h("e5e034")) {
		t.Fatalf("opt ies %x %x", m.Get(FDRX), m.Get(FMSNetCap))
	}
	if s, _ := m.U8(FTMSIStatus); s != 1 {
		t.Fatal("tmsi status")
	}
	// re-encode must be byte identical
	out, err := m.Encode(false)
	if err != nil || !bytes.Equal(out, b) {
		t.Fatalf("re-encode\n got %x\nwant %x", out, b)
	}
}

func TestIdentities(t *testing.T) {
	for _, imsi := range []string{"001010123456789", "20893000000001"} {
		id, err := DecodeEPSMobileID(EncodeEPSMobileIDIMSI(imsi))
		if err != nil || id.Digits != imsi {
			t.Fatalf("imsi %s -> %+v %v", imsi, id, err)
		}
	}
	g := ident.GUTI{GUMMEI: ident.GUMMEI{PLMN: ident.MustPLMN("234", "15"), MMEGI: 0x8001, MMEC: 3}, MTMSI: 0xdeadbeef}
	enc := EncodeEPSMobileIDGUTI(g)
	if enc[0] != 0xf6 || len(enc) != 11 {
		t.Fatalf("guti enc %x", enc)
	}
	id, _ := DecodeEPSMobileID(enc)
	if id.GUTI != g {
		t.Fatalf("guti %+v", id.GUTI)
	}
	sv, _ := DecodeMobileID(EncodeMobileID("3534490123456701", IDIMEISV))
	if sv.Type != IDIMEISV || sv.Digits != "3534490123456701" {
		t.Fatalf("imeisv %+v", sv)
	}
	if !bytes.Equal(EncodeEPSMobileIDIMSI("208930000000001"), h("2980390000000010")) {
		t.Fatalf("imsi enc %x", EncodeEPSMobileIDIMSI("208930000000001"))
	}
}

func TestTAIListAndTimers(t *testing.T) {
	p := ident.MustPLMN("001", "01")
	tais := []ident.TAI{{PLMN: p, TAC: 1}, {PLMN: p, TAC: 7}}
	enc := EncodeTAIList(tais)
	if !bytes.Equal(enc, h("0100f11000010007")) {
		t.Fatalf("tai list %x", enc)
	}
	back, err := DecodeTAIList(enc)
	if err != nil || len(back) != 2 || back[1].TAC != 7 {
		t.Fatalf("decode %+v %v", back, err)
	}
	if GPRSTimer(54*time.Minute) != 0x49 || GPRSTimer(12*time.Minute) != 0x2c || GPRSTimer(0) != 0xe0 {
		t.Fatalf("timers %x %x", GPRSTimer(54*time.Minute), GPRSTimer(12*time.Minute))
	}
	if DecodeGPRSTimer(0x49) != 54*time.Minute {
		t.Fatal("decode timer")
	}
}

func TestQoSAndAMBR(t *testing.T) {
	if got := EncodeEPSQoS(EPSQoS{QCI: 9}); !bytes.Equal(got, []byte{9}) {
		t.Fatalf("non-gbr %x", got)
	}
	q := EPSQoS{QCI: 1, MBRUL: 128, MBRDL: 128, GBRUL: 64, GBRDL: 64}
	d := DecodeEPSQoS(EncodeEPSQoS(q))
	if d != q {
		t.Fatalf("gbr qos %+v", d)
	}
	for _, c := range []struct{ dl, ul uint64 }{{100000, 50000}, {1000000, 1000000}, {64, 8640}, {5000000, 2000000}} {
		dl, ul := DecodeAPNAMBR(EncodeAPNAMBR(c.dl, c.ul))
		tol := func(a, b uint64) bool {
			d := int64(a) - int64(b)
			if d < 0 {
				d = -d
			}
			return uint64(d) <= max(b/10, 128000)
		}
		if !tol(dl, c.dl) || !tol(ul, c.ul) {
			t.Fatalf("ambr %v -> %d/%d", c, dl, ul)
		}
	}
}

func TestMiscIEs(t *testing.T) {
	if DecodeAPN(EncodeAPN("internet.hyperion")) != "internet.hyperion" {
		t.Fatal("apn")
	}
	if n := DecodeNetworkName(EncodeNetworkName("Hyperion")); n != "Hyperion" {
		t.Fatalf("gsm7 name %q", n)
	}
	if n := DecodeNetworkName(EncodeNetworkName("Hyperion_Ω")); n != "Hyperion_Ω" {
		t.Fatalf("ucs2 name %q", n)
	}
	pt, v4, _ := DecodePDNAddress(EncodePDNAddress(PDNIPv4, net.IPv4(10, 45, 0, 2), nil))
	if pt != PDNIPv4 || !v4.Equal(net.IPv4(10, 45, 0, 2)) {
		t.Fatal("pdn address")
	}
	pco := &PCO{}
	pco.Add(PCODNSv4, []byte{8, 8, 8, 8})
	back, err := ParsePCO(pco.Encode())
	if err != nil || !back.Has(PCODNSv4) || back.Has(PCOPCSCFv4) {
		t.Fatal("pco")
	}
	if EncodeTimeZone(3600) != 0x40 || EncodeTimeZone(-5*3600) != 0x0a {
		t.Fatalf("tz %x %x", EncodeTimeZone(3600), EncodeTimeZone(-5*3600))
	}
	st := DecodeBearerStatus(EncodeBearerStatus([]uint8{5, 6, 9}))
	if !st[5] || !st[6] || st[7] || !st[9] {
		t.Fatalf("bearer status %v", st)
	}
	if !bytes.Equal(EncodeEmergencyNumbers([]EmergencyNumber{{Categories: 0x1f, Number: "999"}}), h("031f99f9")) {
		t.Fatal("emergency numbers")
	}
}

func TestSecurityRoundTrip(t *testing.T) {
	for _, algs := range [][2]uint8{{sec.EIA1, sec.EEA1}, {sec.EIA2, sec.EEA2}, {sec.EIA3, sec.EEA3}, {sec.EIA2, sec.EEA0}} {
		kasme := bytes.Repeat([]byte{0x42}, 32)
		mme := &SecurityContext{KSI: 2, KASME: kasme, IntAlg: algs[0], EncAlg: algs[1]}
		ue := &SecurityContext{KSI: 2, KASME: kasme, IntAlg: algs[0], EncAlg: algs[1]}
		mme.DeriveKeys()
		ue.DeriveKeys()
		plain := NewEMM(EMMInformation).Set(FFullName, EncodeNetworkName("Hyperion")).MustEncode(true)
		for i := 0; i < 300; i++ { // crosses the 8-bit sequence wrap
			pdu, err := mme.Seal(plain, SHTIntegrityCiphered, sec.Downlink)
			if err != nil {
				t.Fatal(err)
			}
			got, _, _, err := ue.Open(pdu, sec.Downlink)
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("algs %v iter %d: %v", algs, i, err)
			}
		}
		up, _ := ue.Seal([]byte{0x07, 0x5e}, SHTIntegrityCipheredNew, sec.Uplink)
		if _, _, c, err := mme.Open(up, sec.Uplink); err != nil || c != 0 {
			t.Fatalf("uplink open %v count %d", err, c)
		}
		tampered, _ := ue.Seal([]byte{0x07, 0x5e}, SHTIntegrity, sec.Uplink)
		tampered[len(tampered)-1] ^= 1
		if _, _, _, err := mme.Open(tampered, sec.Uplink); err != ErrMAC {
			t.Fatalf("tamper not detected: %v", err)
		}
		for i := 0; i < 40; i++ { // crosses the 5-bit wrap
			sr, _ := ue.BuildServiceRequest()
			if _, err := mme.VerifyServiceRequest(sr); err != nil {
				t.Fatalf("service request %d: %v (ue %d mme %d)", i, err, ue.ULCount, mme.ULCount)
			}
		}
	}
}
