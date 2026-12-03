package diameter

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestServingSMSCOverTCP(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mID := &Identity{OriginHost: "mme.test", OriginRealm: "test", Apps: []uint32{AppSGd}}
	sID := &Identity{OriginHost: "smsc.test", OriginRealm: "test", Apps: []uint32{AppSGd}}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	packets := make(chan *Message, 4)
	var reply atomic.Uint32
	reply.Store(Success)
	go Serve(ctx, ln, sID, func(_ *Conn, req *Message) *Message {
		packets <- req
		return req.Answer(reply.Load()).Add(sID.Origin()...)
	}, log)
	peer := NewPeer(PeerConfig{Name: "test-smsc", Address: ln.Addr().String(), Apps: []uint32{AppSGd}}, mID, nil, log)
	go peer.Run(ctx)
	for peer.Current() == nil {
		select {
		case <-ctx.Done():
			t.Fatal("SMSC did not open")
		case <-time.After(10 * time.Millisecond):
		}
	}
	s := NewSGd(NewRouter(log, peer), mID, "test", "smsc.test")
	s.TopLevelMSISDN = true
	const imsi = "001010000000001"
	sc := []byte{0x76, 0x98, 0xf0}
	wantNumber := []byte{4, 0x91, 0x21, 0x43, 0xf5}
	ofa, err := s.MOForward(ctx, imsi, "12345", sc, []byte{1, 2})
	if err != nil || !ofa.OK() {
		t.Fatalf("OFA: %v", err)
	}
	ofr := <-packets
	grouped := ofr.Find(AVPUserIdentifier, Vendor3GPP).Children()
	if ofr.Code != CmdOFR || Find(grouped, AVPUserName, 0).String() != imsi || Find(grouped, AVPMSISDN, Vendor3GPP) != nil || !bytes.Equal(ofr.Find(AVPMSISDN, Vendor3GPP).Data, wantNumber) {
		t.Fatal("paired OFR wire fields")
	}
	if err := s.AlertServiceCentre(ctx, imsi, "12345", sc); err != nil {
		t.Fatal(err)
	}
	alr := <-packets
	if alr.Code != 8388648 || alr.App != AppSGd || alr.Find(AVPUserName, 0).String() != imsi || alr.Find(AVPDestinationHost, 0).String() != "smsc.test" || !bytes.Equal(alr.Find(AVPSCAddress, Vendor3GPP).Data, sc) || !bytes.Equal(alr.Find(AVPMSISDN, Vendor3GPP).Data, wantNumber) {
		t.Fatal("paired ALR wire fields")
	}
	if ofr.Find(AVPSessionID, 0).String() == alr.Find(AVPSessionID, 0).String() {
		t.Fatal("OFR and ALR reused Session-Id")
	}
	reply.Store(5001)
	if err := s.AlertServiceCentre(ctx, imsi, "", sc); err == nil {
		t.Fatal("failed ALA acknowledged")
	}
	reply.Store(0)
	if err := s.AlertServiceCentre(ctx, imsi, "", sc); err == nil {
		t.Fatal("ALA without Result-Code acknowledged")
	}
}
