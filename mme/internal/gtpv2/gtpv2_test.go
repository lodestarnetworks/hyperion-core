package gtpv2

import (
	"context"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/mme/internal/ident"
)

func TestCodec(t *testing.T) {
	plmn := ident.MustPLMN("001", "01")
	tai := ident.TAI{PLMN: plmn, TAC: 1}
	ecgi := ident.ECGI{PLMN: plmn, ECI: 0x1001}
	m := New(CreateSessionRequest, 0, true,
		IMSI("001010000000001"), ULI(&tai, &ecgi), ServingNetwork(plmn), U8IE(IERATType, 0, RATTypeEUTRAN),
		FTEID{Interface: IfS11MME, TEID: 0x1234, IPv4: net.IPv4(10, 0, 0, 1)}.IE(0), APN("internet"),
		PAA{Type: PDNIPv4}.IE(), AMBR(100000, 200000),
		Grouped(IEBearerContext, 0, EBI(0, 5), BearerQoS{QCI: 9, PL: 8, PCI: true, PVI: true}.IE()))
	m.Seq = 0xabcdef
	b := m.Marshal()
	if b[0] != 0x48 || b[1] != CreateSessionRequest || int(b[2])<<8|int(b[3]) != len(b)-4 {
		t.Fatalf("header %x", b[:12])
	}
	p, err := Parse(b)
	if err != nil || p.Seq != 0xabcdef || !p.HasTEID || len(p.IEs) != 9 {
		t.Fatalf("parse %+v %v", p, err)
	}
	f, err := ParseFTEID(p.Find(IEFTEID, 0))
	if err != nil || f.TEID != 0x1234 || !f.IPv4.Equal(net.IPv4(10, 0, 0, 1)) || f.Interface != IfS11MME {
		t.Fatalf("fteid %+v %v", f, err)
	}
	bc := p.Find(IEBearerContext, 0).Children()
	q, err := ParseBearerQoS(FindIE(bc, IEBearerQoS, 0))
	if err != nil || q.QCI != 9 || q.PL != 8 || !q.PCI || !q.PVI {
		t.Fatalf("qos %+v %v", q, err)
	}
	if DecodeAPN(p.Find(IEAPN, 0).Data) != "internet" {
		t.Fatal("apn")
	}
	if uli := p.Find(IEULI, 0).Data; uli[0] != 0x18 || len(uli) != 13 {
		t.Fatalf("uli %x", uli)
	}
}

func TestRequestResponseAndEcho(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := Listen("127.0.0.1:0", 7, func(peer *net.UDPAddr, req *Message) *Message {
		if req.Type == CreateSessionRequest {
			return New(CreateSessionResponse, 0x55, true, Cause(CauseAccepted), Recovery(7))
		}
		return nil
	}, log)
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ctx)
	cli, err := Listen("127.0.0.1:0", 1, nil, log)
	if err != nil {
		t.Fatal(err)
	}
	cli.T3 = 200 * time.Millisecond
	var mu sync.Mutex
	var events []PathEvent
	cli.OnPath = func(e PathEvent) { mu.Lock(); events = append(events, e); mu.Unlock() }
	go cli.Serve(ctx)
	rsp, err := cli.Request(ctx, srv.LocalAddr(), New(CreateSessionRequest, 0, true, IMSI("001010000000001")))
	if err != nil || rsp.Type != CreateSessionResponse || rsp.Find(IECause, 0).U8() != CauseAccepted {
		t.Fatalf("rsp %+v %v", rsp, err)
	}
	echo, err := cli.Request(ctx, srv.LocalAddr(), New(EchoRequest, 0, false, Recovery(1)))
	if err != nil || echo.Type != EchoResponse || recoveryOf(echo) != 7 {
		t.Fatalf("echo %+v %v", echo, err)
	}
	// Simulate a peer restart: the server's restart counter changes.
	srv.SetRestart(8)
	if _, err := cli.Request(ctx, srv.LocalAddr(), New(EchoRequest, 0, false, Recovery(1))); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	found := false
	mu.Lock()
	for _, e := range events {
		if e.Restarted && e.OldCounter == 7 && e.NewCounter == 8 {
			found = true
		}
	}
	mu.Unlock()
	if !found {
		t.Fatalf("restart not detected: %+v", events)
	}
	// Unreachable peer -> timeout and path down.
	dead := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	cli.N3 = 1
	if _, err := cli.Request(ctx, dead, New(EchoRequest, 0, false, Recovery(1))); err != ErrTimeout {
		t.Fatalf("expected timeout, got %v", err)
	}
	if cli.PathUp(dead.IP) && len(cli.Paths()) < 2 {
		t.Fatal("path state not tracked")
	}
}
