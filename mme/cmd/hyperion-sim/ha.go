package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"lodestarnetworks.co.uk/mme/internal/ident"
)

// haMetrics reads the standby's hot standby gauges. The lab MMEs use
// self-signed certificates on loopback, so verification is skipped here.
func haMetrics(url string) (map[string]float64, error) {
	cl := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // lab only: loopback, self-signed
	rsp, err := cl.Get(url)
	if err != nil {
		return nil, err
	}
	defer rsp.Body.Close()
	out := map[string]float64{}
	sc := bufio.NewScanner(rsp.Body)
	for sc.Scan() {
		line := sc.Text()
		rest, ok := strings.CutPrefix(line, `hyperion_mme_ha_state{metric="`)
		if !ok {
			continue
		}
		name, val, ok := strings.Cut(rest, `"} `)
		if !ok {
			continue
		}
		v, _ := strconv.ParseFloat(val, 64)
		out[name] = v
	}
	return out, sc.Err()
}

// runHA attaches UEs on the active MME of a hot standby pair, waits until
// the standby holds their contexts, kills the active MME and checks that
// the standby takes over the service address and the UEs carry on with the
// same GUTI, NAS security context and SGW sessions.
func runHA(ctx context.Context, mmeIP net.IP, port int, plmn ident.PLMN, prefix string, sgw *sgwStub, activePID int, standbyMetrics string, log *slog.Logger) int {
	_ = ctx
	fmt.Printf("Hyperion MME hot standby test against %s:%d (SGW stub %s)\n\n", mmeIP, port, sgw.conn.LocalAddr())
	s := &stepper{w: os.Stdout}
	dial := func(d time.Duration) (*enbSim, error) {
		deadline := time.Now().Add(d)
		for {
			e, err := dialENB(mmeIP, port, "sim-enb-ha", 0x3001, plmn, 1, net.IPv4(127, 0, 1, 6), log)
			if err == nil {
				return e, nil
			}
			if time.Now().After(deadline) {
				return nil, err
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	var enb *enbSim
	if !s.step("HA: active MME serving the shared S1 address (S1 SETUP)", func() (err error) {
		enb, err = dial(15 * time.Second)
		return
	}) {
		return 1
	}
	u1 := newUE(imsiN(prefix, 70), key(testK), key(testOPc))
	u2 := newUE(imsiN(prefix, 71), key(testK), key(testOPc))
	if !s.step("HA: two UEs attach on the active MME; one goes idle", func() error {
		if err := u1.attach(enb, "internet"); err != nil {
			return err
		}
		if err := u2.attach(enb, "internet"); err != nil {
			return err
		}
		return u1.release()
	}) {
		return 1
	}
	if !s.step("HA: standby holds both contexts (encrypted replication link)", func() error {
		var last map[string]float64
		var err error
		for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if last, err = haMetrics(standbyMetrics); err == nil && last["standby"] == 1 && last["contexts"] >= 2 {
				return nil
			}
		}
		return fmt.Errorf("standby gauges %v (%v)", last, err)
	}) {
		return 1
	}
	var enb2 *enbSim
	if !s.step("HA: active MME killed -> standby takes over the address", func() error {
		if err := syscall.Kill(activePID, syscall.SIGKILL); err != nil {
			return fmt.Errorf("kill active MME: %w", err)
		}
		t0 := time.Now()
		var err error
		if enb2, err = dial(20 * time.Second); err != nil {
			return err
		}
		fmt.Printf("        (S1 service restored %.1f s after the failure)\n", time.Since(t0).Seconds())
		return nil
	}) {
		return 1
	}
	s.step("HA: idle UE resumes on the standby (same GUTI and NAS keys, SGW session kept)", func() error {
		return u1.serviceRequest(enb2)
	})
	s.step("HA: UE connected at the failure resumes after the S1 loss", func() error {
		return u2.serviceRequest(enb2)
	})
	s.step("HA: detach on the new active deletes the replicated SGW session", func() error {
		return u1.detach()
	})
	if m, err := haMetrics(standbyMetrics); err == nil {
		fmt.Printf("\nnew active MME gauges: active=%v contexts=%v\n", m["active"], m["contexts"])
	}
	fmt.Printf("\n%d passed, %d failed\n", s.passed, s.failed)
	if s.failed > 0 {
		return 1
	}
	return 0
}
