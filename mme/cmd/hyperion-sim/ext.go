package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"

	"lodestarnetworks.co.uk/mme/internal/ident"
)

// extStubs are the peers of the extended feature test.
type extStubs struct {
	smsc  *smscStub
	scef  *scefStub
	gmlc  *gmlcStub
	esmlc *esmlcStub
	sgsn  *sgsnStub
}

// runExt exercises the interfaces beyond the core procedures: SMS in MME
// over SGd, non-IP data over T6a, user plane CIoT suspend and resume,
// location services (SLg, SLs, LPPa) and 2G/3G interworking over S3.
func runExt(ctx context.Context, mmeIP net.IP, port int, plmn ident.PLMN, prefix string, sgw *sgwStub, st extStubs, log *slog.Logger) int {
	_ = ctx
	fmt.Printf("Hyperion MME extended interface test against %s:%d (SGW stub %s)\n\n", mmeIP, port, sgw.conn.LocalAddr())
	s := &stepper{w: os.Stdout}
	var enb *enbSim
	if !s.step("eNB S1 SETUP", func() (err error) {
		enb, err = dialENB(mmeIP, port, "sim-enb-ext", 0x2001, plmn, 1, net.IPv4(127, 0, 1, 5), log)
		return
	}) {
		return 1
	}
	if st.smsc != nil {
		runSGd(s, enb, prefix, st.smsc)
	}
	runUPCIoT(s, enb, prefix, sgw)
	if st.scef != nil {
		runT6a(s, enb, prefix, st.scef)
	}
	if st.gmlc != nil && st.esmlc != nil {
		runLCS(s, enb, prefix, st.gmlc, st.esmlc)
	}
	if st.sgsn != nil {
		runS3(s, enb, prefix, mmeIP, st.sgsn, sgw)
	}
	fmt.Printf("\n%d passed, %d failed\n", s.passed, s.failed)
	if s.failed > 0 {
		return 1
	}
	return 0
}
