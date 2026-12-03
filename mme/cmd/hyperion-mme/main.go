// Command hyperion-mme runs the Hyperion Mobility Management Entity.
//
//	hyperion-mme [run] [-config /etc/hyperion-mme/config.json]
//	hyperion-mme init-config   write a default config for this host
//	hyperion-mme check-config  validate the config and show resolved addresses
//	hyperion-mme detect-ip     print the address the MME would use
//	hyperion-mme hash-password read a password on stdin, print its hash
//	hyperion-mme version
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/logx"
	"lodestarnetworks.co.uk/mme/internal/metrics"
	"lodestarnetworks.co.uk/mme/internal/mme"
	"lodestarnetworks.co.uk/mme/internal/sctp"
	"lodestarnetworks.co.uk/mme/internal/web"
)

var (
	version = "1.0.0-dev"
	commit  = ""
)

func main() {
	cmd := "run"
	args := os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fs.String("config", envOr("HYPERION_MME_CONFIG", "/etc/hyperion-mme/config.json"), "configuration file")
	_ = fs.Parse(args)

	switch cmd {
	case "version":
		fmt.Printf("hyperion-mme %s %s\n", version, commit)
	case "detect-ip":
		cfg, _, err := config.Load(*cfgPath)
		if err != nil {
			cfg = config.Default()
		}
		d, err := config.DetectHostIP(cfg.Network.Interface)
		if err != nil {
			fmt.Fprintln(os.Stderr, "warning:", err)
		}
		fmt.Printf("%s\t(method %s, interface %s)\n", d.IP, d.Method, d.Interface)
	case "hash-password":
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		h, err := web.HashPassword(strings.TrimRight(line, "\r\n"))
		if err != nil {
			fatal(err)
		}
		fmt.Println(h)
	case "check-config":
		cfg, _, err := config.Load(*cfgPath)
		if err != nil {
			fatal(err)
		}
		res, err := cfg.Resolve()
		if err != nil {
			fatal(err)
		}
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Printf("configuration OK\n%s\n", b)
	case "init-config":
		if _, err := os.Stat(*cfgPath); err == nil {
			fatal(fmt.Errorf("%s already exists", *cfgPath))
		}
		cfg := config.Default()
		cfg.ApplyEnv()
		if err := cfg.Save(*cfgPath); err != nil {
			fatal(err)
		}
		fmt.Printf("wrote %s\nweb UI sign-in: %s / %s (you choose your own password at first sign-in)\n",
			*cfgPath, cfg.Web.AdminUser, web.DefaultAdminPassword)
	case "preflight":
		os.Exit(preflight(*cfgPath))
	case "run":
		if err := run(*cfgPath); err != nil {
			fatal(err)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", cmd)
		os.Exit(2)
	}
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "hyperion-mme:", err)
	os.Exit(1)
}

func run(cfgPath string) error {
	cfg, created, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	level := new(slog.LevelVar)
	level.Set(logx.ParseLevel(cfg.Log.Level))
	ring := logx.NewRing(cfg.Log.BufferLines)
	log := logx.New(os.Stdout, cfg.Log.Format, level, ring)
	slog.SetDefault(log)
	log.Info("starting Hyperion MME", "version", version, "commit", commit, "config", cfgPath, "pid", os.Getpid())

	if created {
		if err := cfg.Save(cfgPath); err != nil {
			log.Warn("could not write configuration file", "path", cfgPath, "err", err)
		} else {
			log.Info("wrote configuration", "path", cfgPath)
		}
	}
	if err := sctp.Available(); err != nil {
		return fmt.Errorf("kernel SCTP is not available (%v); run 'modprobe sctp' or install the linux-modules-extra package", err)
	}
	res, err := cfg.Resolve()
	if err != nil {
		return err
	}
	if res.Warning != "" {
		log.Warn("address detection", "warning", res.Warning)
	}
	if res.Detected {
		log.Info("MME address configured automatically", "ip", res.Detection.IP, "method", res.Detection.Method,
			"interface", res.Detection.Interface, "s1_mme", res.S1IPs, "s11", res.S11IP, "diameter_source", res.DiameterSource)
	} else {
		log.Info("MME addresses from configuration", "s1_mme", res.S1IPs, "s11", res.S11IP, "diameter_source", res.DiameterSource)
	}

	// sig fires on SIGINT/SIGTERM; run keeps every network function alive
	// until the graceful drain has finished.
	sig, stopSig := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSig()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reg := metrics.NewRegistry()
	m, err := mme.New(cfg, res, reg, log)
	if err != nil {
		return err
	}

	did := &diameter.Identity{OriginHost: res.OriginHost, OriginRealm: res.OriginRealm, ProductName: "hyperion-mme",
		VendorID: diameter.Vendor3GPP, Firmware: 100, StateID: uint32(time.Now().Unix()), Apps: identityApps(cfg),
		HostIPs: []net.IP{res.S11IP}}
	router := diameter.NewRouter(log)
	handler := m.DiameterHandler(did)
	outboundHandler := handler
	if cfg.LCS.SLgListen != "" {
		outboundHandler = func(c *diameter.Conn, req *diameter.Message) *diameter.Message {
			if req.App == diameter.AppSLg {
				return diameter.AnswerFor(did, req, req.App, diameter.AuthorizationRejected, false)
			}
			return handler(c, req)
		}
	}
	for _, pc := range cfg.Diameter.Peers {
		p := diameter.NewPeer(diameter.PeerConfig{DirectMTReplay: cfg.SMS.DirectMTReplay, Name: pc.Name, Address: pc.Address, Transport: pc.Transport, Realm: pc.Realm,
			Host: pc.Host, Apps: peerApps(pc), Watchdog: time.Duration(cfg.Diameter.WatchdogSec) * time.Second,
			Source: res.DiameterSource}, did, outboundHandler, log)
		router.Add(p)
	}
	outboundPeers := router.Peers()
	var inboundSLg *diameter.Peer
	if cfg.LCS.SLgListen != "" {
		inboundSLg = diameter.NewInboundSLgPeer(cfg.LCS.GMLCHost, cfg.LCS.GMLCRealm, net.ParseIP(cfg.LCS.GMLCPeerIP), did, handler, log)
		router.Add(inboundSLg)
	}
	startPeers := func() error {
		if inboundSLg != nil {
			ln, err := net.Listen("tcp", cfg.LCS.SLgListen)
			if err != nil {
				return fmt.Errorf("SLg listen %s: %w", cfg.LCS.SLgListen, err)
			}
			go inboundSLg.ServeInboundSLg(ctx, ln)
		}
		for _, p := range outboundPeers {
			go p.Run(ctx)
		}
		return nil
	}
	s6a := diameter.NewS6a(router, did)
	s6a.SMSInMME, s6a.MMENumber, s6a.NonIP = cfg.SMS.SGd(), cfg.SMS.MMENumber, cfg.SCEF.Enabled
	m.SetS6a(s6a)
	m.SetS13(s6a)
	if cfg.SMS.SGd() {
		smsc := diameter.NewSGd(router, did, cfg.SMS.SMSCRealm, cfg.SMS.SMSCHost)
		smsc.TopLevelMSISDN = cfg.SMS.TopLevelMSISDN
		m.SetSMSC(smsc)
	}
	if cfg.SCEF.Enabled {
		m.SetSCEF(diameter.NewT6a(router, did))
	}
	if cfg.LCS.Enabled && cfg.LCS.GMLCRealm != "" {
		slgRouter := router
		if inboundSLg != nil {
			slgRouter = diameter.NewRouter(log, inboundSLg)
		}
		m.SetGMLC(diameter.NewSLg(slgRouter, did, cfg.LCS.GMLCRealm, cfg.LCS.GMLCHost))
	}
	if cfg.HA.Enabled {
		// Hot standby: only the active MME connects to Diameter peers and
		// serves S1/S11; the role decides when that starts.
		node, err := mme.NewHANode(m, cfg.HA, log)
		if err != nil {
			return err
		}
		var once sync.Once
		node.OnActivate = func() (err error) {
			once.Do(func() {
				if err = m.Start(ctx); err == nil {
					err = startPeers()
				}
			})
			return err
		}
		node.OnStepDown = func() {
			log.Error("hot standby: another MME holds the active role; exiting so the service manager restarts this one as standby")
			os.Exit(3)
		}
		go node.Run(ctx)
	} else {
		if err := m.Start(ctx); err != nil {
			return err
		}
		if err := startPeers(); err != nil {
			m.Stop()
			return err
		}
	}

	restart := make(chan struct{}, 1)
	srv := web.New(web.Deps{MME: m, Registry: reg, Ring: ring, LogLevel: level, ConfigPath: cfgPath,
		Version: version, Commit: commit, Log: log, Restart: func() { restart <- struct{}{} },
		Peers: func() []diameter.PeerStatus {
			var out []diameter.PeerStatus
			for _, p := range router.Peers() {
				out = append(out, p.Status())
			}
			return out
		}})
	webCtx, webCancel := context.WithCancel(context.Background())
	webErr := make(chan error, 1)
	go func() { webErr <- srv.Run(webCtx) }()

	doRestart := false
	select {
	case <-sig.Done():
		log.Info("shutdown requested")
	case <-restart:
		doRestart = true
		log.Info("restart requested")
	case err := <-webErr:
		if err != nil {
			log.Error("web server failed", "err", err)
		}
	}
	if cfg.MME.DrainSeconds > 0 && !doRestart {
		m.Drain(time.Duration(cfg.MME.DrainSeconds) * time.Second)
	}
	m.Stop()
	cancel()
	webCancel()
	time.Sleep(300 * time.Millisecond)
	if doRestart {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		log.Info("re-executing", "exe", exe)
		return syscall.Exec(exe, os.Args, os.Environ())
	}
	log.Info("stopped")
	return nil
}
