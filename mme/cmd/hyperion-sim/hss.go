package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os/signal"
	"syscall"
	"time"

	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/hss"
)

// runHSS serves a lab HSS over Diameter (S6a, and S13 when an equipment list
// is given) for the MMEs under test. The MME itself has no HSS; this one is
// only for the lab and for trying the MME out without a real core.
func runHSS(listen, db, eirPath, realm string, log *slog.Logger) int {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		fail(fmt.Errorf("-listen: %w", err))
	}
	apps := []uint32{diameter.AppS6a}
	if eirPath != "" {
		apps = append(apps, diameter.AppS13)
	}
	id := &diameter.Identity{OriginHost: "hss." + realm, OriginRealm: realm, ProductName: "hyperion-sim-hss",
		VendorID: diameter.Vendor3GPP, StateID: uint32(time.Now().Unix()), Apps: apps}
	if ip := net.ParseIP(host); ip != nil {
		id.HostIPs = []net.IP{ip}
	}
	h, err := hss.Open(db, id, log)
	if err != nil {
		fail(fmt.Errorf("subscriber database: %w", err))
	}
	handler := h.Handler()
	if eirPath != "" {
		eir, err := hss.OpenEIR(eirPath, id, log)
		if err != nil {
			fail(fmt.Errorf("equipment list: %w", err))
		}
		s6a := handler
		handler = func(c *diameter.Conn, req *diameter.Message) *diameter.Message {
			if req.App == diameter.AppS13 {
				return eir.Handle(req)
			}
			return s6a(c, req)
		}
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		fail(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	fmt.Printf("lab HSS on %s (realm %s): %d subscribers from %s\n", listen, realm, h.Count(), db)
	diameter.Serve(ctx, ln, id, handler, log)
	<-ctx.Done()
	return 0
}
