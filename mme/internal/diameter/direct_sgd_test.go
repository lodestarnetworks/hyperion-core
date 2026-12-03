package diameter

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"
)

func TestDirectMTRequiresConfiguredOutboundPeerAndMatchingCEA(t *testing.T) {
	id := &Identity{OriginHost: "mme.test", OriginRealm: "test"}
	sms := &Identity{OriginHost: "smsc.test", OriginRealm: "test"}
	cer := NewRequest(CmdCER, AppCommon, false)
	cer.HBH, cer.E2E = 2, 7
	cea := cer.Answer(Success).Add(sms.Origin()...)
	p := &Peer{cfg: PeerConfig{Host: sms.OriginHost, Realm: sms.OriginRealm, Apps: []uint32{AppSGd}}}
	req := MTForwardRequest(sms, "session", id.OriginHost, id.OriginRealm, "001010000000001", []byte{0x21}, []byte{1}, false)
	c := &Conn{id: id, PeerApps: []uint32{AppSGd}}
	test := func(want bool) {
		t.Helper()
		if got := c.DirectMTOrigin(sms.OriginHost, sms.OriginRealm, req); got != want {
			t.Fatalf("direct peer accepted=%v want=%v", got, want)
		}
	}
	test(false)
	cea.E2E++
	c.admitDirectSMSC(p, cer, cea)
	test(false)
	cea.E2E--
	c.PeerApps = nil
	c.admitDirectSMSC(p, cer, cea)
	test(false)
	c.PeerApps = []uint32{AppSGd}
	bad := &Peer{cfg: PeerConfig{Host: "hss.test", Realm: "test", Apps: []uint32{AppS6a}}}
	c.admitDirectSMSC(bad, cer, cea)
	test(false)
	c.admitDirectSMSC(p, cer, cea)
	test(true)
	req.Find(AVPOriginHost, 0).Data = []byte("hss.test")
	test(false)
	req.Find(AVPOriginHost, 0).Data = []byte("SMSC.TEST")
	test(true)
	req.Find(AVPDestinationHost, 0).Data = []byte("other.test")
	test(false)
	req.Find(AVPDestinationHost, 0).Data = []byte("mme.test")
	req.Add(Str(AVPOriginRealm, 0, "test"))
	test(false)
}

func TestDirectMTPipelinedBehindCEA(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	id := &Identity{OriginHost: "mme.test", OriginRealm: "test"}
	sms := &Identity{OriginHost: "smsc.test", OriginRealm: "test"}
	p := NewPeer(PeerConfig{Name: "smsc", Host: sms.OriginHost, Realm: sms.OriginRealm, Address: ln.Addr().String(), Apps: []uint32{AppSGd}, DirectMTReplay: true}, id,
		func(c *Conn, req *Message) *Message {
			if !c.DirectMTOrigin(sms.OriginHost, sms.OriginRealm, req) {
				return req.Answer(AuthorizationRejected)
			}
			return req.Answer(Success)
		}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); _ = p.session(ctx) }()
	raw, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
	b, err := ReadMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	cer, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	cea := cer.Answer(Success).Add(sms.Origin()...).Add(U32(AVPAuthApplicationID, 0, AppSGd))
	req := MTForwardRequest(sms, "session", id.OriginHost, id.OriginRealm, "001010000000001", []byte{0x21}, []byte{1}, false)
	req.HBH, req.E2E = 11, 33
	if _, err := raw.Write(append(cea.Marshal(), req.Marshal()...)); err != nil {
		t.Fatal(err)
	}
	b, err = ReadMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := answer.Result(); err != nil || answer.HBH != req.HBH {
		t.Fatalf("pipelined TFR failed: %v", err)
	}
	cancel()
	raw.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("peer did not stop")
	}
}
