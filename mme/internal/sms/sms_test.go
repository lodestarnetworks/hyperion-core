package sms

import (
	"bytes"
	"testing"
)

func TestCPRoundTrip(t *testing.T) {
	// From the SGs lab: CP-DATA (TI 0, from the originator) carrying RP-SMMA.
	in := []byte{0x09, 0x01, 0x02, 0x06, 0x01}
	c, err := ParseCP(in)
	if err != nil || c.Type != CPData || c.TI != 0 || c.ToOrig {
		t.Fatalf("parse: %+v %v", c, err)
	}
	r, err := ParseRP(c.RPDU)
	if err != nil || r.MTI != RPSMMA || r.MR != 1 {
		t.Fatalf("rp: %+v %v", r, err)
	}
	if !bytes.Equal(c.Marshal(), in) {
		t.Fatalf("marshal %x", c.Marshal())
	}
	ack := (&CP{TI: 3, ToOrig: true, Type: CPAck}).Marshal()
	if !bytes.Equal(ack, []byte{0xb9, 0x04}) {
		t.Fatalf("CP-ACK %x", ack)
	}
	if _, err := ParseCP([]byte{0x09, 0x01, 0x05, 0x00}); err == nil {
		t.Fatal("short CP-DATA accepted")
	}
}

func TestRPData(t *testing.T) {
	tpdu := []byte{0x01, 0x07, 0x0b, 0x91, 0x44, 0x77, 0x00, 0x00, 0x00, 0xf1, 0x00, 0x00, 0x02, 0xc8, 0x34}
	mo := &RP{MTI: RPDataMS, MR: 7, DA: Address("447700900000"), UserData: tpdu}
	b := mo.Marshal()
	if b[2] != 0 || b[3] != 7 || b[4] != 0x91 {
		t.Fatalf("encoding %x", b)
	}
	r, err := ParseRP(b)
	if err != nil || r.MR != 7 || Digits(r.DA) != "447700900000" || !bytes.Equal(r.UserData, tpdu) || len(r.OA) != 0 {
		t.Fatalf("parse %+v %v", r, err)
	}
	if got := FromSCAddress(SCAddress(r.DA)); !bytes.Equal(got, r.DA) {
		t.Fatalf("SC address round trip %x", got)
	}
	if TPDUType(tpdu) != 1 {
		t.Fatal("not SMS-SUBMIT")
	}
}

func TestRPErrorAndAck(t *testing.T) {
	e := (&RP{MTI: RPErrorN, MR: 9, Cause: RPTemporaryFailure, UserData: []byte{0x01, 0x00}}).Marshal()
	want := []byte{5, 9, 1, 41, 0x41, 2, 0x01, 0x00}
	if !bytes.Equal(e, want) {
		t.Fatalf("RP-ERROR %x want %x", e, want)
	}
	r, err := ParseRP(e)
	if err != nil || r.Cause != RPTemporaryFailure || len(r.UserData) != 2 {
		t.Fatalf("parse %+v %v", r, err)
	}
	a := (&RP{MTI: RPAckMS, MR: 4}).Marshal()
	if !bytes.Equal(a, []byte{2, 4}) {
		t.Fatalf("RP-ACK %x", a)
	}
}
