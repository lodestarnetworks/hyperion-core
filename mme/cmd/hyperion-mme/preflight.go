package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/sctp"
)

// preflight checks, without serving any UE, that this host can reach every
// core function the configuration names: kernel SCTP and the S1 address,
// each Diameter peer (CER/CEA), each SGW-C and pool peer (GTPv2 echo from
// the S11 address, which SGW-Cs use for MME allow-lists) and each MSC/VLR.
func preflight(path string) int {
	cfg, _, err := config.Load(path)
	if err != nil {
		fatal(err)
	}
	res, err := cfg.Resolve()
	if err != nil {
		fatal(err)
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	failed := 0
	row := func(ok bool, check, target, detail string) {
		mark := "ok  "
		if !ok {
			mark = "FAIL"
			failed++
		}
		fmt.Printf("  %s  %-26s %-26s %s\n", mark, check, target, detail)
	}
	fmt.Printf("Hyperion MME pre-flight (%s)\n  S1-MME %v:%d   S11 %s:%d   Diameter %s / %s\n\n", path, res.S1IPs,
		cfg.Network.S1Port, res.S11IP, cfg.Network.S11Port, res.OriginHost, res.OriginRealm)

	if ln, err := sctp.Listen(res.S1IPs, cfg.Network.S1Port, sctp.Config{OutStreams: 2, InStreams: 2}); err != nil {
		row(false, "S1-MME listen", fmt.Sprintf("%v:%d", res.S1IPs, cfg.Network.S1Port), err.Error()+" (kernel SCTP missing, address not on this host, or the MME is already running)")
	} else {
		ln.Close()
		row(true, "S1-MME listen", fmt.Sprintf("%v:%d", res.S1IPs, cfg.Network.S1Port), "kernel SCTP works and the address is local")
	}

	id := &diameter.Identity{OriginHost: res.OriginHost, OriginRealm: res.OriginRealm, ProductName: "hyperion-mme",
		VendorID: diameter.Vendor3GPP, Firmware: 100, StateID: uint32(time.Now().Unix()),
		Apps: identityApps(cfg), HostIPs: []net.IP{res.S11IP}}
	for _, pc := range cfg.Diameter.Peers {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		cea, err := diameter.Probe(ctx, diameter.PeerConfig{Name: pc.Name, Address: pc.Address, Transport: pc.Transport,
			Realm: pc.Realm, Host: pc.Host, Watchdog: 30 * time.Second, Source: res.DiameterSource}, id, quiet)
		cancel()
		if err != nil {
			hint := ""
			if cea != nil {
				hint = " (the peer refused this MME's identity: add it as a Diameter peer there)"
			}
			row(false, "Diameter "+pc.Name, pc.Address, err.Error()+hint)
			continue
		}
		host := cea.Find(diameter.AVPOriginHost, 0).String()
		realm := cea.Find(diameter.AVPOriginRealm, 0).String()
		want, wantName := diameter.AppS6a, "S6a"
		if apps := peerApps(pc); len(apps) > 0 {
			want, wantName = apps[0], strings.ToUpper(pc.Applications[0])
		}
		advertised := false
		for _, a := range cea.AVPs {
			if (a.Code == diameter.AVPAuthApplicationID && (a.Uint32() == want || a.Uint32() == diameter.AppRelay)) || a.Code == diameter.AVPVendorSpecificAppID {
				for _, c := range append([]*diameter.AVP{a}, a.Children()...) {
					if c.Code == diameter.AVPAuthApplicationID && (c.Uint32() == want || c.Uint32() == diameter.AppRelay) {
						advertised = true
					}
				}
			}
		}
		detail := fmt.Sprintf("CER/CEA ok with %s (realm %s)", host, realm)
		if !advertised {
			detail += "; " + wantName + " not advertised (a relay or DRA?)"
		}
		row(true, "Diameter "+pc.Name, pc.Address, detail)
	}

	gtp, err := gtpv2.Listen(net.JoinHostPort(res.S11IP.String(), "0"), 1, nil, quiet)
	if err != nil {
		row(false, "S11 socket", res.S11IP.String(), err.Error())
	} else {
		gtp.T3, gtp.N3 = 1500*time.Millisecond, 1
		ctx, cancel := context.WithCancel(context.Background())
		go gtp.Serve(ctx)
		echo := func(check, name, addr string) {
			ua, err := gtpAddr(addr)
			if err != nil {
				row(false, check+" "+name, addr, err.Error())
				return
			}
			rctx, rcancel := context.WithTimeout(ctx, 4*time.Second)
			rsp, err := gtp.Request(rctx, ua, gtpv2.New(gtpv2.EchoRequest, 0, false, gtpv2.Recovery(1)))
			rcancel()
			if err != nil {
				row(false, check+" "+name, ua.String(), "no echo response (unreachable, firewalled, or this MME's S11 address "+res.S11IP.String()+" is not in its allowed MME list)")
				return
			}
			rec := "-"
			if r := rsp.Find(gtpv2.IERecovery, 0); r != nil {
				rec = strconv.Itoa(int(r.U8()))
			}
			row(true, check+" "+name, ua.String(), "echo ok, restart counter "+rec)
		}
		for _, g := range cfg.Gateways.SGW {
			echo("SGW-C", g.Name, g.Address)
		}
		for _, p := range cfg.Pool.Peers {
			echo("pool peer", p.Name, p.Address)
		}
		cancel()
		gtp.Close()
	}

	for _, v := range cfg.SGs.VLRs {
		ip, port, err := v.SCTPAddr()
		if err == nil {
			var c *sctp.Conn
			if c, err = sctp.Dial(nil, ip, port, sctp.Config{OutStreams: 2, InStreams: 2}, 4*time.Second); err == nil {
				c.Close()
			}
		}
		if err != nil {
			row(false, "SGs "+v.Name, v.Address, err.Error())
		} else {
			row(true, "SGs "+v.Name, v.Address, "SCTP association ok")
		}
	}
	if n := len(cfg.Admission.IMSIs); n > 0 {
		row(true, "admission", "allow-list", fmt.Sprintf("%d IMSI entr%s may register; everyone else is turned away (EMM cause #%d)", n,
			map[bool]string{true: "y", false: "ies"}[n == 1], cfg.Admission.RejectCause))
	} else {
		row(true, "admission", "open", "every subscriber the HSS knows may register")
	}
	fmt.Println()
	if failed > 0 {
		fmt.Printf("%d check(s) failed\n", failed)
		return 1
	}
	fmt.Println("all checks passed")
	return 0
}

func gtpAddr(a string) (*net.UDPAddr, error) {
	host, port := a, "2123"
	if h, p, err := net.SplitHostPort(a); err == nil {
		host, port = h, p
	}
	ip := net.ParseIP(host)
	n, err := strconv.Atoi(port)
	if ip == nil || err != nil {
		return nil, fmt.Errorf("invalid address %q", a)
	}
	return &net.UDPAddr{IP: ip, Port: n}, nil
}

var _ = os.Exit
