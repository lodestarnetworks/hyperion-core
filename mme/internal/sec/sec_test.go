package sec

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func hx(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

func TestSBoxes(t *testing.T) {
	if snowSR[0] != 0x63 || snowSR[1] != 0x7c || snowSR[0xff] != 0x16 {
		t.Fatalf("AES sbox wrong: %x %x %x", snowSR[0], snowSR[1], snowSR[0xff])
	}
	want := []byte{0x25, 0x24, 0x73, 0x67, 0xd7, 0xae, 0x5c, 0x30}
	if !bytes.Equal(snowSQ[:8], want) {
		t.Fatalf("SQ prefix %x want %x", snowSQ[:8], want)
	}
	for name, box := range map[string]*[256]byte{"S0": &zucS0, "S1": &zucS1, "SQ": &snowSQ} {
		var seen [256]bool
		for _, v := range box {
			if seen[v] {
				t.Fatalf("%s is not a permutation (dup %#x)", name, v)
			}
			seen[v] = true
		}
	}
}

func TestSnow3GKeystream(t *testing.T) {
	// SNOW 3G specification test set 1.
	g := newSnow3G([4]uint32{0x2bd6459f, 0x82c5b300, 0x952c4910, 0x4881ff48},
		[4]uint32{0xea024714, 0xad5c4d84, 0xdf1f9b25, 0x1c0bf45f})
	if z1, z2 := g.next(), g.next(); z1 != 0xabee9704 || z2 != 0x7ac31373 {
		t.Fatalf("keystream %08x %08x", z1, z2)
	}
}

func TestEEA1(t *testing.T) {
	// TS 33.401 C.1 test set 1 (identical to UEA2 test set 1).
	key := hx("d3c5d592327fb11c4035c6680af8c6d1")
	pt := hx("981ba6824c1bfb1ab485472029b71d808ce33e2cc3c0b5fc1f3de8a6dc66b1f0")
	want := hx("5d5bfe75eb04f68ce0a12377ea00b37d47c6a0ba06309155086a859c4341b378")
	got := EEA1Cipher(key, 0x398a59b4, 0x15, 1, pt, 253)
	if !bytes.Equal(got, want[:len(got)]) && !bytes.Equal(got[:31], want[:31]) {
		t.Fatalf("EEA1 got %x\nwant %x", got, want)
	}
}

func TestEIA1(t *testing.T) {
	// TS 33.401 C.3 128-EIA1 test set 1.
	mac := EIA1MAC(hx("2bd6459f82c5b300952c49104881ff48"), 0x38a6f056, 0x1f, 0,
		hx("3332346263393861373479"), 88)
	if !bytes.Equal(mac[:], hx("731f1165")) {
		t.Fatalf("EIA1 mac %x", mac)
	}
	mac = EIA1MAC(hx("7e5e94431e11d73828d739cc6ced4573"), 0x36af6144, 0x18, 1,
		hx("b3d3c9170a4e1632f60f861013d22d84b726b6a278d802d1eeaf1321ba5929dc"), 254)
	if !bytes.Equal(mac[:], hx("e3259f6f")) {
		t.Fatalf("EIA1 set2 mac %x", mac)
	}
}

func TestEEA2(t *testing.T) {
	// TS 33.401 C.1 128-EEA2 test set 1.
	key := hx("d3c5d592327fb11c4035c6680af8c6d1")
	pt := hx("981ba6824c1bfb1ab485472029b71d808ce33e2cc3c0b5fc1f3de8a6dc66b1f0")
	want := hx("e9fed8a63d155304d71df20bf3e82214b20ed7dad2f233dc3c22d7bdeeed8e78")
	got := EEA2Cipher(key, 0x398a59b4, 0x15, 1, pt, 253)
	if !bytes.Equal(got[:31], want[:31]) {
		t.Fatalf("EEA2 got %x\nwant %x", got, want)
	}
}

func TestCMAC(t *testing.T) {
	// RFC 4493 examples 1 and 2.
	k := hx("2b7e151628aed2a6abf7158809cf4f3c")
	if m := CMAC(k, nil, 0); !bytes.Equal(m[:], hx("bb1d6929e95937287fa37d129b756746")) {
		t.Fatalf("cmac empty %x", m)
	}
	msg := hx("6bc1bee22e409f96e93d7e117393172a")
	if m := CMAC(k, msg, 128); !bytes.Equal(m[:], hx("070a16b46b4d4144f79bdd9dd04a287c")) {
		t.Fatalf("cmac 16 %x", m)
	}
	msg40 := hx("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411")
	if m := CMAC(k, msg40, 320); !bytes.Equal(m[:], hx("dfa66747de9ae63030ca32611497c827")) {
		t.Fatalf("cmac 40 %x", m)
	}
}

func TestZUCKeystream(t *testing.T) {
	cases := []struct {
		key, iv string
		z1, z2  uint32
	}{
		{"00000000000000000000000000000000", "00000000000000000000000000000000", 0x27bede74, 0x018082da},
		{"ffffffffffffffffffffffffffffffff", "ffffffffffffffffffffffffffffffff", 0x0657cfa0, 0x7096398b},
		{"3d4c4be96a82fdaeb58f641db17b455b", "84319aa8de6915ca1f6bda6bfbd8c766", 0x14f1c272, 0x3279c419},
	}
	for i, c := range cases {
		z := newZUC(hx(c.key), hx(c.iv))
		if a, b := z.next(), z.next(); a != c.z1 || b != c.z2 {
			t.Fatalf("case %d: %08x %08x", i, a, b)
		}
	}
}

func TestEIA3(t *testing.T) {
	mac := EIA3MAC(make([]byte, 16), 0, 0, 0, []byte{0, 0, 0, 0}, 1)
	if !bytes.Equal(mac[:], hx("c8a9595e")) {
		t.Fatalf("EIA3 set1 %x", mac)
	}
	mac = EIA3MAC(hx("47054125561eb2dda94059da05097850"), 0x561eb2dd, 0x14, 0, make([]byte, 12), 90)
	if !bytes.Equal(mac[:], hx("6719a088")) {
		t.Fatalf("EIA3 set2 %x", mac)
	}
}

func TestEEA3(t *testing.T) {
	key := hx("173d14ba5003731d7a60049470f00a29")
	pt := hx("6cf65340735552ab0c9752fa6f9025fe0bd675d9005875b200000000")
	want := hx("a6c85fc66afb8533aafc2518dfe784940ee1e4b030238cc800000000")
	got := EEA3Cipher(key, 0x66035492, 0xf, 0, pt, 193)
	if !bytes.Equal(got[:24], want[:24]) {
		t.Fatalf("EEA3 got %x\nwant %x", got, want)
	}
}

func TestMilenage(t *testing.T) {
	// TS 35.208 test set 1.
	k := hx("465b5ce8b199b49faa5f0a2ee238a6bc")
	opc, _ := OPc(k, hx("cdc202d5123e20f62b6d676ac72cb318"))
	if !bytes.Equal(opc[:], hx("cd63cb71954a9f4e48a5994e37a02baf")) {
		t.Fatalf("OPc %x", opc)
	}
	m, _ := NewMilenage(k, opc[:])
	rand := hx("23553cbe9637a89d218ae64dae47bf35")
	macA, macS := m.F1(rand, hx("ff9bb4d0b607"), hx("b9b9"))
	if !bytes.Equal(macA[:], hx("4a9ffac354dfafb3")) || !bytes.Equal(macS[:], hx("01cfaf9ec4e871e9")) {
		t.Fatalf("f1 %x f1* %x", macA, macS)
	}
	res, ck, ik, ak := m.F2345(rand)
	if !bytes.Equal(res[:], hx("a54211d5e3ba50bf")) || !bytes.Equal(ck[:], hx("b40ba9a3c58b2a05bbf0d987b21bf8cb")) ||
		!bytes.Equal(ik[:], hx("f769bcd751044604127672711c6d3441")) || !bytes.Equal(ak[:], hx("aa689c648370")) {
		t.Fatalf("f2345 %x %x %x %x", res, ck, ik, ak)
	}
	if aks := m.F5Star(rand); !bytes.Equal(aks[:], hx("451e8beca43b")) {
		t.Fatalf("f5* %x", aks)
	}
}

func TestAKARoundTrip(t *testing.T) {
	k := hx("465b5ce8b199b49faa5f0a2ee238a6bc")
	opc := hx("cd63cb71954a9f4e48a5994e37a02baf")
	m, _ := NewMilenage(k, opc)
	rand := hx("23553cbe9637a89d218ae64dae47bf35")
	v := m.GenerateVector(rand, hx("000000000021"), hx("8000"), hx("00f110"))
	res, _, _, _, err := m.UEAuthenticate(v.RAND[:], v.AUTN[:], nil, [6]byte{})
	if err != nil || !bytes.Equal(res, v.XRES) {
		t.Fatalf("UE auth failed: %v", err)
	}
	// Resync path.
	sqnMS := [6]byte{0, 0, 0, 0, 0x10, 0}
	_, _, _, auts, err := m.UEAuthenticate(v.RAND[:], v.AUTN[:], func([6]byte) bool { return false }, sqnMS)
	if err != ErrSyncFailure {
		t.Fatalf("expected sync failure, got %v", err)
	}
	got, err := m.Resync(v.RAND[:], auts)
	if err != nil || got != sqnMS {
		t.Fatalf("resync %x %v", got, err)
	}
}

func TestNASAlgorithmsRoundTrip(t *testing.T) {
	key := hx("000102030405060708090a0b0c0d0e0f")
	msg := []byte("hyperion NAS payload for EEA/EIA self-consistency")
	for alg := uint8(0); alg <= 3; alg++ {
		c, err := Cipher(alg, key, 7, 0, Downlink, msg)
		if err != nil {
			t.Fatal(err)
		}
		p, _ := Cipher(alg, key, 7, 0, Downlink, c)
		if !bytes.Equal(p, msg) {
			t.Fatalf("EEA%d round trip failed", alg)
		}
		m1, _ := MAC(alg, key, 7, 0, Uplink, msg)
		m2, _ := MAC(alg, key, 8, 0, Uplink, msg)
		if alg != 0 && m1 == m2 {
			t.Fatalf("EIA%d MAC does not depend on COUNT", alg)
		}
	}
}

func TestKDF(t *testing.T) {
	kasme := bytes.Repeat([]byte{0x11}, 32)
	if len(KeNB(kasme, 0)) != 32 || len(AlgKey(kasme, NASIntAlg, EIA2)) != 16 {
		t.Fatal("bad lengths")
	}
	if bytes.Equal(AlgKey(kasme, NASIntAlg, 2), AlgKey(kasme, NASEncAlg, 2)) {
		t.Fatal("distinguisher ignored")
	}
}
