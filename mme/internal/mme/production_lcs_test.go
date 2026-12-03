package mme

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/lcsap"
	"lodestarnetworks.co.uk/mme/internal/sctp"
)

func TestSLsSourceOnAssociation(t *testing.T) {
	if err := sctp.Available(); err != nil {
		t.Skip("kernel SCTP unavailable:", err)
	}
	ln, err := sctp.Listen([]net.IP{net.ParseIP("127.0.0.1")}, 0, sctp.Config{OutStreams: 4, InStreams: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cfg := config.Default()
	cfg.LCS = config.LCS{Enabled: true, ESMLC: ln.Addr().String(), ESMLCSource: "127.0.0.2"}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	m := &MME{ctx: ctx, cfg: cfg, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	m.startLCS()
	accepted := make(chan *sctp.Conn, 1)
	go func() { c, _ := ln.Accept(); accepted <- c }()
	select {
	case c := <-accepted:
		if c == nil {
			t.Fatal("accept failed")
		}
		defer c.Close()
		peer := c.RemoteAddr().(*sctp.Addr)
		if len(peer.IPs) != 1 || !peer.IPs[0].Equal(net.ParseIP("127.0.0.2")) {
			t.Fatalf("unexpected E-SMLC peer %v", peer)
		}
	case <-ctx.Done():
		t.Fatal("no E-SMLC association")
	}
}

func TestPinnedGMLCRequiresESMLCResult(t *testing.T) {
	c := ident.ECGI{}
	u := UE{m: &MME{cells: []cellLocation{{est: lcsap.Estimate{Latitude: 0, Longitude: 0, Uncertainty: 42}}}}, ecgi: c, lcs: &lcsSession{req: &diameter.LocationRequest{RequireESMLC: true}}}
	got := u.cellResult(false)
	if got.Code != diameter.ErrorPositioningFailed || !got.Experimental || len(got.Estimate) != 0 {
		t.Fatal("substituted a cell position in GNSS-only mode")
	}
	u.lcs.req.RequireESMLC = false
	if got := u.cellResult(false); got.Code != diameter.Success || len(got.Estimate) == 0 {
		t.Fatal("ordinary cell-ID fallback was lost")
	}
}
