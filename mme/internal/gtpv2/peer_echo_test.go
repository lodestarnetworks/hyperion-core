package gtpv2

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"
)

// Concurrent ordinary transactions from separate peers can have identical
// sequence numbers. Only the expected endpoint may complete a pending request.
func TestPendingResponseBelongsToExactPeer(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	client, err := Listen("127.0.0.1:0", 0, nil, log)
	if err != nil {
		t.Fatal(err)
	}
	client.T3 = time.Second
	go client.Serve(ctx)
	servers := make([]*net.UDPConn, 2)
	for i := range servers {
		servers[i], err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer servers[i].Close()
	}
	out := make(chan *Message, 1)
	go func() {
		rsp, _ := client.Request(ctx, servers[0].LocalAddr().(*net.UDPAddr), New(EchoRequest, 0, false, Recovery(0)))
		out <- rsp
	}()
	b := make([]byte, 1024)
	servers[0].SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := servers[0].ReadFromUDP(b)
	if err != nil {
		t.Fatal(err)
	}
	req, err := Parse(b[:n])
	if err != nil {
		t.Fatal(err)
	}
	earlier := New(EchoResponse, 0, false, Recovery(1))
	earlier.Seq = req.Seq
	if _, err := servers[1].WriteToUDP(earlier.Marshal(), client.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	good := New(EchoResponse, 0, false, Recovery(2))
	good.Seq = req.Seq
	if _, err := servers[0].WriteToUDP(good.Marshal(), client.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	rsp := <-out
	if rsp == nil || recoveryOf(rsp) != 2 {
		t.Fatal("accepted a different peer's transaction")
	}
}

func TestMonitorMarksSolicitedEcho(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := Listen("127.0.0.1:0", 0, nil, log)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Listen("127.0.0.1:0", 7, nil, log)
	if err != nil {
		t.Fatal(err)
	}
	go c.Serve(ctx)
	go s.Serve(ctx)
	go c.Monitor(ctx, s.LocalAddr(), time.Minute)
	for ctx.Err() == nil {
		for _, p := range c.Paths() {
			if p.Recovery == 7 && !p.LastEchoResponse.IsZero() {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("no solicited Echo Response recorded")
}
