// Command hyperion-sim is the Hyperion MME test harness: an SGW-C/PGW-C
// stub plus simulated eNodeBs and UEs (with a MILENAGE USIM) that drive
// every major MME procedure over real SCTP, GTPv2-C and Diameter.
//
//	hyperion-sim gen-subscribers -n 100 -o subscribers.json
//	hyperion-sim hss  -listen 127.0.0.8:13868 -db subscribers.json
//	hyperion-sim e2e  -mme 10.20.0.36 -sgw 127.0.0.2:2123
//	hyperion-sim load -mme 10.20.0.36 -sgw 127.0.0.2:2123 -n 1000 -c 100
//	hyperion-sim pool -mme 127.0.0.4 -mme2 127.0.0.5 -sgw 127.0.0.2:2123
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/mme/internal/hss"
	"lodestarnetworks.co.uk/mme/internal/ident"
)

const (
	testK   = "465b5ce8b199b49faa5f0a2ee238a6bc"
	testOPc = "cd63cb71954a9f4e48a5994e37a02baf"
)

func imsiN(prefix string, i int) string { return fmt.Sprintf("%s%010d", prefix, i) }

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: hyperion-sim gen-subscribers|hss|e2e|load|hold|pool|ext|ha|reactivation [flags]")
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	n := fs.Int("n", 10, "number of UEs / subscribers")
	out := fs.String("o", "subscribers.json", "output file (gen-subscribers)")
	mme := fs.String("mme", "", "MME S1-MME address (default: auto-detected host IP)")
	mme2 := fs.String("mme2", "", "second MME of the pool (pool test)")
	amfAddr := fs.String("amf", "", "address for the N26 AMF stub (pool test)")
	sgw2Addr := fs.String("sgw2", "", "address for a second SGW stub used by the second MME (pool test)")
	vlrAddr := fs.String("vlr", "", "address for the SGs MSC/VLR stub (e2e test)")
	smscAddr := fs.String("smsc", "", "address for the SGd SMS centre stub (ext test)")
	scefAddr := fs.String("scef", "", "address for the T6a SCEF stub (ext test)")
	gmlcAddr := fs.String("gmlc", "", "address for the SLg GMLC stub (ext test)")
	esmlcAddr := fs.String("esmlc", "", "SCTP address for the SLs E-SMLC stub (ext test)")
	sgsnAddr := fs.String("sgsn", "", "address for the S3 SGSN stub (ext test)")
	activePID := fs.Int("active-pid", 0, "process ID of the active MME to kill (ha test)")
	standbyMetrics := fs.String("standby-metrics", "", "metrics URL of the standby MME (ha test)")
	port := fs.Int("port", 36412, "MME S1-MME SCTP port")
	sgwAddr := fs.String("sgw", "127.0.0.2:2123", "address for the SGW stub")
	conc := fs.Int("c", 50, "concurrency (load)")
	plmnS := fs.String("plmn", "001-01", "PLMN of the simulated network")
	hssListen := fs.String("listen", "127.0.0.1:3868", "Diameter listen address (hss)")
	hssDB := fs.String("db", "subscribers.json", "subscriber database (hss)")
	hssEIR := fs.String("eir", "", "equipment list served over S13 (hss)")
	hssRealm := fs.String("realm", "", "Diameter realm (hss; default: from -plmn)")
	verbose := fs.Bool("v", false, "verbose logging")
	_ = fs.Parse(os.Args[2:])

	lvl := slog.LevelWarn
	if *verbose {
		lvl = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	plmn, err := ident.ParsePLMN(*plmnS)
	if err != nil {
		fail(err)
	}
	prefix := plmn.MCC() + plmn.MNC()

	switch cmd {
	case "hss":
		realm := *hssRealm
		if realm == "" {
			realm = plmn.Realm()
		}
		os.Exit(runHSS(*hssListen, *hssDB, *hssEIR, realm, log))
	case "gen-subscribers":
		var subs []hss.Subscriber
		for i := 1; i <= *n; i++ {
			subs = append(subs, hss.Subscriber{IMSI: imsiN(prefix, i), Name: fmt.Sprintf("sim-ue-%d", i), MSISDN: fmt.Sprintf("44770090%04d", i),
				K: testK, OPc: testOPc, AMF: "8000", AMBRUL: 50_000_000, AMBRDL: 100_000_000,
				APNs: []hss.APN{{Name: "internet", PDNType: "ipv4", QCI: 9, ARP: 8}, {Name: "ims", PDNType: "ipv4", QCI: 5, ARP: 1}},
				// Subscribers ending in 31 are barred from NR (EN-DC tests).
				NRSecondaryNotAllowed: i%100 == 31, NR5GSNotAllowed: i%100 == 31})
			if i%100 == 90 {
				// Non-IP data through an SCEF (T6a tests): the default APN.
				subs[len(subs)-1].APNs = append([]hss.APN{{Name: "nidd", PDNType: "non-ip", QCI: 9, ARP: 8,
					NonIPDelivery: "scef", SCEFID: "scef.lab.hyperion", SCEFRealm: "lab.hyperion"}}, subs[len(subs)-1].APNs...)
			}
		}
		b, _ := json.MarshalIndent(subs, "", "  ")
		if err := os.WriteFile(*out, b, 0o600); err != nil {
			fail(err)
		}
		fmt.Printf("wrote %d subscribers to %s\n", len(subs), *out)
	case "e2e", "load", "hold", "pool", "ext", "ha", "reactivation":
		mmeIP := net.ParseIP(*mme)
		if mmeIP == nil {
			c, err := net.Dial("udp4", "192.0.2.1:9")
			if err != nil {
				fail(err)
			}
			mmeIP = c.LocalAddr().(*net.UDPAddr).IP
			c.Close()
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		sgw, err := newSGW(*sgwAddr, log)
		if err != nil {
			fail(fmt.Errorf("SGW stub: %w", err))
		}
		go sgw.serve(ctx)
		if cmd == "reactivation" {
			if err := runReactivation(ctx, mmeIP, *port, plmn, prefix, sgw, log); err != nil {
				fail(err)
			}
			return
		}
		if cmd == "pool" {
			b := net.ParseIP(*mme2)
			if b == nil {
				fail(fmt.Errorf("pool test needs -mme2"))
			}
			var amf *amfStub
			if *amfAddr != "" {
				if amf, err = newAMF(*amfAddr, 0xca, 0x3f1, sgw.ip, log); err != nil {
					fail(fmt.Errorf("AMF stub: %w", err))
				}
				go amf.serve(ctx)
			}
			var sgw2 *sgwStub
			if *sgw2Addr != "" {
				if sgw2, err = newSGW(*sgw2Addr, log); err != nil {
					fail(fmt.Errorf("second SGW stub: %w", err))
				}
				go sgw2.serve(ctx)
			}
			os.Exit(runPool(ctx, mmeIP, b, *port, plmn, prefix, sgw, sgw2, amf, log))
		}
		if cmd == "hold" {
			os.Exit(runHold(ctx, mmeIP, *port, plmn, prefix, sgw, *n, log))
		}
		if cmd == "ha" {
			os.Exit(runHA(ctx, mmeIP, *port, plmn, prefix, sgw, *activePID, *standbyMetrics, log))
		}
		if cmd == "ext" {
			var st extStubs
			if *smscAddr != "" {
				if st.smsc, err = newSMSC(*smscAddr, log); err != nil {
					fail(fmt.Errorf("SMS centre stub: %w", err))
				}
			}
			if *scefAddr != "" {
				if st.scef, err = newSCEF(*scefAddr, log); err != nil {
					fail(fmt.Errorf("SCEF stub: %w", err))
				}
			}
			if *gmlcAddr != "" {
				if st.gmlc, err = newGMLC(*gmlcAddr, log); err != nil {
					fail(fmt.Errorf("GMLC stub: %w", err))
				}
			}
			if *esmlcAddr != "" {
				if st.esmlc, err = newESMLC(*esmlcAddr, log); err != nil {
					fail(fmt.Errorf("E-SMLC stub: %w", err))
				}
			}
			if *sgsnAddr != "" {
				if st.sgsn, err = newSGSN(*sgsnAddr, log); err != nil {
					fail(fmt.Errorf("SGSN stub: %w", err))
				}
			}
			os.Exit(runExt(ctx, mmeIP, *port, plmn, prefix, sgw, st, log))
		}
		if cmd == "e2e" {
			var vlr *vlrStub
			if *vlrAddr != "" {
				if vlr, err = newVLR(*vlrAddr, plmn, log); err != nil {
					fail(fmt.Errorf("VLR stub: %w", err))
				}
			}
			os.Exit(runE2E(ctx, mmeIP, *port, plmn, prefix, sgw, vlr, *n, log))
		}
		os.Exit(runLoad(ctx, mmeIP, *port, plmn, prefix, sgw, *n, *conc, log))
	default:
		fail(fmt.Errorf("unknown command %q", cmd))
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "hyperion-sim:", err)
	os.Exit(1)
}

func key(s string) []byte { b, _ := hex.DecodeString(s); return b }

type stepper struct {
	failed int
	passed int
	w      io.Writer
}

func (s *stepper) step(name string, fn func() error) bool {
	t0 := time.Now()
	err := fn()
	ms := float64(time.Since(t0).Microseconds()) / 1000
	if err != nil {
		s.failed++
		fmt.Fprintf(s.w, "  FAIL  %-58s %7.1f ms  %v\n", name, ms, err)
		return false
	}
	s.passed++
	fmt.Fprintf(s.w, "  PASS  %-58s %7.1f ms\n", name, ms)
	return true
}

func runE2E(ctx context.Context, mmeIP net.IP, port int, plmn ident.PLMN, prefix string, sgw *sgwStub, vlr *vlrStub, n int, log *slog.Logger) int {
	fmt.Printf("Hyperion MME end-to-end test against %s:%d (SGW stub %s)\n\n", mmeIP, port, sgw.conn.LocalAddr())
	s := &stepper{w: os.Stdout}
	var enb1, enb2 *enbSim
	if !s.step("eNB-1 S1 SETUP (SCTP association, PPID 18)", func() (err error) {
		enb1, err = dialENB(mmeIP, port, "sim-enb-1", 0x1001, plmn, 1, net.IPv4(127, 0, 1, 1), log)
		return
	}) {
		return 1
	}
	if !s.step("eNB-2 S1 SETUP", func() (err error) {
		enb2, err = dialENB(mmeIP, port, "sim-enb-2", 0x1002, plmn, 2, net.IPv4(127, 0, 1, 2), log)
		return
	}) {
		return 1
	}
	defer enb1.close()
	defer enb2.close()

	u := newUE(imsiN(prefix, 1), key(testK), key(testOPc))
	sgwCheck := func(want bool) error {
		sess := sgw.session(u.imsi)
		if sess == nil {
			return fmt.Errorf("SGW has no session")
		}
		sgw.mu.Lock()
		defer sgw.mu.Unlock()
		for _, b := range sess.bearers {
			if (b.enbTEID != 0) != want {
				return fmt.Errorf("SGW bearer %d eNB TEID set=%v, want %v", b.ebi, b.enbTEID != 0, want)
			}
		}
		return nil
	}
	ok := s.step("Attach (AKA, SMC, ESM info, ULR, CSR, ICS, MBR)", func() error {
		if err := u.attach(enb1, "internet"); err != nil {
			return err
		}
		time.Sleep(150 * time.Millisecond)
		if u.ip == nil {
			return fmt.Errorf("no IP allocated")
		}
		return sgwCheck(true)
	})
	if !ok {
		return 1
	}
	fmt.Printf("        UE %s attached: GUTI %s, IP %s, EBI %d\n", u.imsi, u.guti, u.ip, u.pdnEBI)
	s.step("S1 release on inactivity (Release Access Bearers)", func() error {
		if err := u.release(); err != nil {
			return err
		}
		time.Sleep(100 * time.Millisecond)
		return sgwCheck(false)
	})
	s.step("Downlink data -> paging -> SERVICE REQUEST", func() error {
		if err := sgw.downlinkData(ctx, u.imsi); err != nil {
			return err
		}
		e, err := u.awaitPaging()
		if err != nil {
			return err
		}
		if err := u.serviceRequest(e); err != nil {
			return err
		}
		time.Sleep(150 * time.Millisecond)
		return sgwCheck(true)
	})
	var imsEBI uint8
	s.step("UE-requested PDN connectivity (IMS APN)", func() (err error) {
		imsEBI, err = u.pdnConnect("ims")
		return
	})
	var dedEBI uint8
	s.step("Dedicated bearer QCI 1 (Create Bearer Request, VoLTE)", func() error {
		done := make(chan error, 1)
		go func() {
			var qci uint8
			var err error
			dedEBI, qci, err = u.acceptDedicated()
			if err == nil && qci != 1 {
				err = fmt.Errorf("QCI %d, want 1", qci)
			}
			done <- err
		}()
		ebi, _, err := sgw.createBearer(ctx, u.imsi, imsEBI)
		if uerr := <-done; uerr != nil {
			return uerr
		}
		if err != nil {
			return err
		}
		if ebi != dedEBI {
			return fmt.Errorf("SGW saw EBI %d, UE %d", ebi, dedEBI)
		}
		return nil
	})
	s.step("Dedicated bearer deactivation (Delete Bearer Request)", func() error {
		done := make(chan error, 1)
		go func() {
			ebi, err := u.acceptBearerRelease()
			if err == nil && ebi != dedEBI {
				err = fmt.Errorf("deactivated EBI %d, want %d", ebi, dedEBI)
			}
			done <- err
		}()
		err := sgw.deleteBearer(ctx, u.imsi, dedEBI)
		if uerr := <-done; uerr != nil {
			return uerr
		}
		return err
	})
	s.step("X2 handover eNB-1 -> eNB-2 (Path Switch, NH/NCC=1)", func() error {
		return u.x2Handover(enb2, []uint8{u.pdnEBI, imsEBI})
	})
	s.step("S1 handover eNB-2 -> eNB-1 (HO Required/Request/Command/Notify)", func() error {
		return u.s1Handover(enb1)
	})
	s.step("SON configuration transfer eNB-1 -> eNB-2 (X2 address discovery)", func() error {
		return sonTransfer(enb1, enb2)
	})
	s.step("S1 handover eNB-1 -> eNB-2, indirect forwarding via SGW", func() error {
		if err := u.s1HandoverOpts(enb2, 3, false, sgw.ip); err != nil {
			return err
		}
		if n := sgw.stats.cidft.Load(); n != 1 {
			return fmt.Errorf("SGW saw %d indirect tunnel requests, want 1", n)
		}
		return nil
	})
	s.step("S1 release, then periodic TAU from idle", func() error {
		if err := u.release(); err != nil {
			return err
		}
		return u.tau(enb1)
	})
	s.step("SERVICE REQUEST after TAU", func() error {
		return u.serviceRequest(enb1)
	})
	s.step("UE-initiated detach", func() error {
		if err := u.detach(); err != nil {
			return err
		}
		time.Sleep(100 * time.Millisecond)
		if sgw.session(u.imsi) != nil {
			return fmt.Errorf("SGW session still present after detach")
		}
		if c, d := sgw.stats.cidft.Load(), sgw.stats.didft.Load(); c != d {
			return fmt.Errorf("%d indirect forwarding tunnels created but %d deleted", c, d)
		}
		return nil
	})
	s.step("Re-attach of the same subscriber", func() error {
		if err := u.attach(enb2, "internet"); err != nil {
			return err
		}
		return u.detach()
	})
	if n > 1 {
		runENDC(s, enb1, prefix, sgw)
		runEIR(s, enb1, prefix)
		if vlr != nil {
			runSGs(s, enb1, prefix, vlr)
		}
		runPWS(s, mmeIP, enb1)
		runCIoT(s, enb1, prefix, sgw)
		s.step(fmt.Sprintf("%d further UEs attach and detach in parallel", n-1), func() error {
			var wg sync.WaitGroup
			errs := make(chan error, n)
			for i := 2; i <= n; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					x := newUE(imsiN(prefix, i), key(testK), key(testOPc))
					e := enb1
					if i%2 == 0 {
						e = enb2
					}
					if err := x.attach(e, "internet"); err != nil {
						errs <- fmt.Errorf("UE %d attach: %w", i, err)
						return
					}
					if err := x.detach(); err != nil {
						errs <- fmt.Errorf("UE %d detach: %w", i, err)
					}
				}(i)
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				return err
			}
			return nil
		})
	}
	fmt.Printf("\n%d passed, %d failed. SGW stub saw CSR=%d MBR=%d DSR=%d RAB=%d CBR=%d DBR=%d\n", s.passed, s.failed,
		sgw.stats.csr.Load(), sgw.stats.mbr.Load(), sgw.stats.dsr.Load(), sgw.stats.rab.Load(), sgw.stats.cbr.Load(), sgw.stats.dbr.Load())
	if s.failed > 0 {
		return 1
	}
	return 0
}

func runLoad(ctx context.Context, mmeIP net.IP, port int, plmn ident.PLMN, prefix string, sgw *sgwStub, n, conc int, log *slog.Logger) int {
	var enbs []*enbSim
	for i := 0; i < 4; i++ {
		e, err := dialENB(mmeIP, port, fmt.Sprintf("load-enb-%d", i+1), 0x20000+uint32(i), plmn, uint16(10+i), net.IPv4(127, 0, 2, byte(i+1)), log)
		if err != nil {
			fail(err)
		}
		defer e.close()
		enbs = append(enbs, e)
	}
	fmt.Printf("Load test: %d UEs, concurrency %d, %d eNBs, MME %s:%d\n", n, conc, len(enbs), mmeIP, port)
	var attachLat, detachLat []time.Duration
	var mu sync.Mutex
	var failures atomic.Int64
	var firstErr atomic.Value
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	t0 := time.Now()
	for i := 1; i <= n; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			u := newUE(imsiN(prefix, i), key(testK), key(testOPc))
			u.timeout = 30 * time.Second
			a0 := time.Now()
			if err := u.attach(enbs[i%len(enbs)], "internet"); err != nil {
				failures.Add(1)
				firstErr.CompareAndSwap(nil, err.Error())
				return
			}
			a := time.Since(a0)
			d0 := time.Now()
			if err := u.detach(); err != nil {
				failures.Add(1)
				firstErr.CompareAndSwap(nil, err.Error())
				return
			}
			mu.Lock()
			attachLat = append(attachLat, a)
			detachLat = append(detachLat, time.Since(d0))
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	el := time.Since(t0)
	pct := func(d []time.Duration, p float64) time.Duration {
		if len(d) == 0 {
			return 0
		}
		sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
		return d[int(float64(len(d)-1)*p)]
	}
	ok := len(attachLat)
	fmt.Printf("completed %d/%d attach+detach cycles in %s (%.0f attaches/s), failures %d\n", ok, n, el.Round(time.Millisecond),
		float64(ok)/el.Seconds(), failures.Load())
	fmt.Printf("attach latency p50 %s  p95 %s  p99 %s   detach p50 %s  p95 %s\n", pct(attachLat, .5).Round(time.Microsecond),
		pct(attachLat, .95).Round(time.Microsecond), pct(attachLat, .99).Round(time.Microsecond),
		pct(detachLat, .5).Round(time.Microsecond), pct(detachLat, .95).Round(time.Microsecond))
	if v := firstErr.Load(); v != nil {
		fmt.Println("first error:", v)
	}
	if failures.Load() > 0 {
		return 1
	}
	return 0
}

// runHold attaches n UEs (half of them then go idle, one gets a VoLTE
// bearer) and keeps them registered until interrupted, for UI demos.
func runHold(ctx context.Context, mmeIP net.IP, port int, plmn ident.PLMN, prefix string, sgw *sgwStub, n int, log *slog.Logger) int {
	var enbs []*enbSim
	for i, tac := range []uint16{1, 2, 3} {
		e, err := dialENB(mmeIP, port, fmt.Sprintf("hyperion-cell-%c", 'A'+i), 0x30000+uint32(i), plmn, tac, net.IPv4(127, 0, 3, byte(i+1)), log)
		if err != nil {
			fail(err)
		}
		enbs = append(enbs, e)
	}
	for i := 1; i <= n; i++ {
		u := newUE(imsiN(prefix, i), key(testK), key(testOPc))
		if err := u.attach(enbs[i%len(enbs)], "internet"); err != nil {
			fmt.Println("attach failed:", err)
			continue
		}
		switch {
		case i == 1:
			ebi, _ := u.pdnConnect("ims")
			go u.acceptDedicated()
			sgw.createBearer(ctx, u.imsi, ebi)
		case i%2 == 0:
			u.release()
		}
	}
	fmt.Printf("%d UEs attached on %d eNBs; holding (Ctrl-C to stop)\n", n, len(enbs))
	<-ctx.Done()
	return 0
}
