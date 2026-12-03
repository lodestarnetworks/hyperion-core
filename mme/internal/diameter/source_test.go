package diameter

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/mme/internal/sctp"
)

// An MME that shares a host with other Diameter clients binds its
// connections, so that the HSS sees the MME's own address.
func TestDialBindsSourceTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Addr, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			accepted <- nil
			return
		}
		accepted <- c.RemoteAddr()
		c.Close()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p := &Peer{cfg: PeerConfig{Address: ln.Addr().String(), Source: net.ParseIP("127.0.0.2")}}
	tr, err := p.dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	got, ok := (<-accepted).(*net.TCPAddr)
	if !ok || !got.IP.Equal(net.ParseIP("127.0.0.2")) {
		t.Fatalf("HSS side saw %v, want source 127.0.0.2", got)
	}

	// Without a source the kernel chooses, as before.
	go func() {
		c, err := ln.Accept()
		if err != nil {
			accepted <- nil
			return
		}
		accepted <- c.RemoteAddr()
		c.Close()
	}()
	p = &Peer{cfg: PeerConfig{Address: ln.Addr().String()}}
	tr2, err := p.dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tr2.Close()
	if got, ok := (<-accepted).(*net.TCPAddr); !ok || !got.IP.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("unbound dial seen from %v, want 127.0.0.1", got)
	}
}

func TestDialBindsSourceSCTP(t *testing.T) {
	if err := sctp.Available(); err != nil {
		t.Skip("kernel SCTP not available:", err)
	}
	ln, err := sctp.Listen([]net.IP{net.ParseIP("127.0.0.1")}, 0, sctp.Config{OutStreams: 2, InStreams: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			accepted <- "accept: " + err.Error()
			return
		}
		accepted <- c.RemoteAddr().String()
		c.Close()
	}()
	port := ln.Addr().(*sctp.Addr).Port
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p := &Peer{cfg: PeerConfig{Address: net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), Transport: "sctp",
		Source: net.ParseIP("127.0.0.2")}}
	tr, err := p.dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	got := <-accepted
	if !strings.Contains(got, "127.0.0.2") || strings.Contains(got, "127.0.0.1") {
		t.Fatalf("HSS side saw association from %q, want only 127.0.0.2", got)
	}
}
