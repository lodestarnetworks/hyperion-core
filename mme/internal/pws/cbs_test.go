package pws

import (
	"strings"
	"testing"
)

func TestContent(t *testing.T) {
	dcs, c, err := Content("Flood warning: move to higher ground now.")
	if err != nil || dcs != 0x0f || c[0] != 1 || len(c) != 1+83 {
		t.Fatalf("gsm7: dcs %x len %d err %v", dcs, len(c), err)
	}
	if c[83] != byte((41*7+7)/8) {
		t.Fatalf("information length %d", c[83])
	}
	dcs, c, err = Content(strings.Repeat("Ω", 50))
	if err != nil || dcs != 0x48 || c[0] != 2 {
		t.Fatalf("ucs2: dcs %x pages %d err %v", dcs, c[0], err)
	}
	if _, _, err := Content(strings.Repeat("x", 93*16)); err == nil {
		t.Fatal("over-long text accepted")
	}
	if s := SerialNumber(ScopePLMN, 5, 0); s != 0x4050 {
		t.Fatalf("serial %04x", s)
	}
}
