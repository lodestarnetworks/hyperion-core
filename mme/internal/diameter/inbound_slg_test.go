package diameter

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"lodestarnetworks.co.uk/mme/internal/lcsap"
	"log/slog"
	"net"
	"testing"
	"time"
)

func TestPinnedGMLCDuplex(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mme := &Identity{OriginHost: "mme.example", OriginRealm: "example"}
	gmlc := &Identity{OriginHost: "gmlc.example", OriginRealm: "example", Apps: []uint32{AppSLg}}
	called := make(chan struct{}, 1)
	peer := NewInboundSLgPeer(gmlc.OriginHost, gmlc.OriginRealm, net.ParseIP("127.0.0.1"), mme, func(c *Conn, m *Message) *Message {
		req, err := ParsePLR(m)
		if err != nil || req.ClientType != 2 || !req.RequireESMLC {
			t.Errorf("SLg request: %+v, %v", req, err)
		}
		called <- struct{}{}
		return AnswerPLR(mme, m, LocationResult{Code: Success, Estimate: []byte{0x10, 0, 0, 0, 0, 0, 0, 5}, Fulfilled: true, AgeMinutes: 0})
	}, log)
	ln, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	go peer.ServeInboundSLg(ctx, ln)
	dial := func(source string) *tcpTransport {
		t.Helper()
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
		c, err := d.DialContext(ctx, "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(3 * time.Second))
		return &tcpTransport{c: c, r: bufio.NewReader(c)}
	}
	cer := func(id *Identity) *Message {
		r := NewRequest(CmdCER, AppCommon, false)
		(&Conn{id: id}).capabilities(r)
		return r
	}
	exchange := func(c *tcpTransport, m *Message) *Message {
		t.Helper()
		if err := c.Write(m.Marshal()); err != nil {
			t.Fatal(err)
		}
		b, err := c.Read()
		if err != nil {
			t.Fatal(err)
		}
		a, err := Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	wrongIP := dial("127.0.0.3")
	if _, err = wrongIP.Read(); err == nil {
		t.Fatal("unexpected connection from another local source")
	}
	other := *gmlc
	other.OriginHost = "second.example"
	wrongHost := dial("127.0.0.1")
	if a := exchange(wrongHost, cer(&other)); a.Find(AVPResultCode, 0).Uint32() != 3010 || peer.Current() != nil {
		t.Fatal("unconfigured identity admitted")
	}
	noApp := *gmlc
	noApp.Apps = []uint32{AppS6a}
	if a := exchange(dial("127.0.0.1"), cer(&noApp)); a.Find(AVPResultCode, 0).Uint32() != NoCommonApplication {
		t.Fatal("incompatible application admitted")
	}
	pre := dial("127.0.0.1")
	if err := pre.Write(NewRequest(CmdDWR, AppCommon, false).Add(gmlc.Origin()...).Marshal()); err != nil {
		t.Fatal(err)
	}
	if _, err := pre.Read(); err == nil {
		t.Fatal("watchdog exchange before CER")
	}
	valid := dial("127.0.0.1")
	a := exchange(valid, cer(gmlc))
	if a.Result() != nil || !offersSLg(a) || !matchesIdentity(a, mme.OriginHost, mme.OriginRealm) {
		t.Fatalf("CEA: %v", a)
	}
	plr := ProvideLocationRequest(gmlc, "test;1", mme.OriginHost, mme.OriginRealm, "001010000000000", 2, 1)
	for i, a := range plr.AVPs {
		if a.Code == AVPLCSClientType {
			plr.AVPs[i] = U32(AVPLCSClientType, 0, 2)
		}
	}
	if a := exchange(valid, plr); a.Result() != nil || a.Find(AVPLocationEstimate, 0) == nil || a.Find(AVPLocationEstimate, 0).Data[0] != 0x01 {
		t.Fatalf("PLA: %+v", a)
	}
	select {
	case <-called:
	default:
		t.Fatal("PLR handler did not run")
	}
	watch := exchange(valid, NewRequest(CmdDWR, AppCommon, false).Add(gmlc.Origin()...))
	if watch.Result() != nil || watch.Code != CmdDWR {
		t.Fatal("watchdog failure")
	}
	r := NewSLg(NewRouter(log, peer), mme, gmlc.OriginRealm, gmlc.OriginHost)
	reported := make(chan error, 1)
	go func() {
		reported <- r.LocationReport(ctx, Report{Event: EventEmergencyRelease, IMSI: "001010000000000", Estimate: []byte{0x10, 0, 0, 0, 0, 0, 0, 5}})
	}()
	data, err := valid.Read()
	if err != nil {
		t.Fatal(err)
	}
	lrr, err := Parse(data)
	if err != nil || lrr.Code != CmdLRR || lrr.Find(AVPLocationEstimate, 0) == nil || lrr.Find(AVPLocationEstimate, 0).Data[0] != 1 {
		t.Fatal("LRR not delivered on admitted connection")
	}
	if err := valid.Write(lrr.Answer(Success).Add(gmlc.Origin()...).Marshal()); err != nil {
		t.Fatal(err)
	}
	if err := <-reported; err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := valid.Read(); err == nil {
		t.Fatal("active connection survived shutdown")
	}
}

func TestPinnedGMLCPrivacy(t *testing.T) {
	id := &Identity{OriginHost: "gmlc.example", OriginRealm: "example"}
	plr := ProvideLocationRequest(id, "test;privacy", "mme.example", "example", "001010000000000", 1, -1)
	plr.pinnedGMLC = true
	for i, a := range plr.AVPs {
		if a.Code == AVPLCSClientType {
			plr.AVPs[i] = U32(AVPLCSClientType, 0, 1)
		}
	}
	if _, err := ParsePLR(plr); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		v       uint32
		allowed bool
	}{{0, true}, {1, false}, {2, false}, {3, false}, {4, false}} {
		req := *plr
		req.AVPs = append([]*AVP(nil), plr.AVPs...)
		req.Add(Group(2521, Vendor3GPP, U32(2512, Vendor3GPP, tc.v)))
		if _, err := ParsePLR(&req); (err == nil) != tc.allowed {
			t.Errorf("privacy condition %d: %v", tc.v, err)
		}
		for i, a := range req.AVPs {
			if a.Code == AVPLCSClientType {
				req.AVPs[i] = U32(AVPLCSClientType, 0, 0)
			}
		}
		if _, err := ParsePLR(&req); err != nil {
			t.Errorf("emergency client privacy AVP %d: %v", tc.v, err)
		}
	}
}

func TestNativeGNSSLocationEstimateWire(t *testing.T) {
	// Synthetic point generated by the serving VectorCore SLs APER encoder
	// and converted by its production GMLC adapter (no subscriber fixture).
	wire, _ := hex.DecodeString("10404000008040000026")
	want, _ := hex.DecodeString("01400000c0000013")
	est, err := lcsap.DecGeographicalArea(wire)
	if err != nil {
		t.Fatal(err)
	}
	got := gmlcEstimate(est.GAD())
	if got.Code != AVPLocationEstimate || got.Vendor != 0 || !bytes.Equal(got.Data, want) {
		t.Fatalf("native GMLC AVP: %x, want %x", got.Data, want)
	}
}
