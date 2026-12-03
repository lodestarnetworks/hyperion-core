package gtpv2

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/mme/internal/ident"
)

func sampleMMContext() *MMContext {
	k := bytes.Repeat([]byte{0xab}, 32)
	nh := bytes.Repeat([]byte{0x5a}, 32)
	return &MMContext{KSI: 3, IntAlg: 2, EncAlg: 1, DLCount: 0x0102, ULCount: 0x0a0b, KASME: k,
		DRX: []byte{0x00, 0x0a}, NH: nh, NCC: 2, SubAMBRUL: 100000, SubAMBRDL: 200000, UsedAMBRUL: 50000, UsedAMBRDL: 60000,
		UENetCap: []byte{0xf0, 0xf0, 0xc0, 0x40}, MSNetCap: []byte{0xe5, 0xe0, 0x34}, MEI: ident.EncodeTBCD("3534490123456701"),
		AddSecCap: []byte{0xe0, 0x00, 0xe0, 0x00}}
}

func samplePDN() *PDNConnection {
	return &PDNConnection{APN: "internet", SelectionMode: 0, IPv4: net.IPv4(10, 45, 0, 7), LinkedEBI: 5,
		PGWC: FTEID{Interface: IfS5S8PGWC, TEID: 0x9005, IPv4: net.IPv4(127, 0, 0, 2)},
		Bearers: []BearerContext{{EBI: 5, QoS: BearerQoS{QCI: 9, PL: 8, PCI: true, PVI: true},
			SGWU: &FTEID{Interface: IfS1USGW, TEID: 0x1001, IPv4: net.IPv4(127, 0, 0, 2)},
			PGWU: &FTEID{Interface: IfS5S8PGWU, TEID: 0x101001, IPv4: net.IPv4(127, 0, 0, 2)}}},
		AMBRUL: 50000, AMBRDL: 100000, ChargingChars: []byte{0x08, 0x00}, PDNType: 1}
}

func TestMMContextRoundTrip(t *testing.T) {
	c := sampleMMContext()
	got, err := ParseMMContext(c.IE(0))
	if err != nil {
		t.Fatal(err)
	}
	if got.KSI != 3 || got.IntAlg != 2 || got.EncAlg != 1 || got.DLCount != 0x0102 || got.ULCount != 0x0a0b ||
		!bytes.Equal(got.KASME, c.KASME) || !bytes.Equal(got.NH, c.NH) || got.NCC != 2 || !bytes.Equal(got.DRX, c.DRX) ||
		got.SubAMBRDL != 200000 || got.UsedAMBRUL != 50000 || !bytes.Equal(got.UENetCap, c.UENetCap) ||
		!bytes.Equal(got.MSNetCap, c.MSNetCap) || !bytes.Equal(got.MEI, c.MEI) || !bytes.Equal(got.AddSecCap, c.AddSecCap) {
		t.Fatalf("round trip mismatch: %+v", got)
	}
	plain := &MMContext{KSI: 1, KASME: c.KASME, UENetCap: c.UENetCap}
	if got, err = ParseMMContext(plain.IE(0)); err != nil || got.NH != nil || got.KSI != 1 {
		t.Fatalf("minimal context: %+v %v", got, err)
	}
}

func TestPDNConnectionRoundTrip(t *testing.T) {
	p := samplePDN()
	got, err := ParsePDNConnection(p.IE(0))
	if err != nil {
		t.Fatal(err)
	}
	if got.APN != "internet" || !got.IPv4.Equal(p.IPv4) || got.LinkedEBI != 5 || got.PGWC.TEID != 0x9005 ||
		len(got.Bearers) != 1 || got.Bearers[0].SGWU.TEID != 0x1001 || got.Bearers[0].PGWU.TEID != 0x101001 ||
		got.Bearers[0].QoS.QCI != 9 || got.AMBRDL != 100000 || got.PDNType != 1 {
		t.Fatalf("round trip mismatch: %+v", got)
	}
}

func TestTargetIDAndGUTI(t *testing.T) {
	plmn := ident.MustPLMN("001", "01")
	for _, tid := range []TargetID{
		{Type: TargetMacroENB, PLMN: plmn, ID: 0x1001, TAC: 201},
		{Type: TargetHomeENB, PLMN: plmn, ID: 0x0abcdef, TAC: 7},
		{Type: TargetGNB, PLMN: plmn, ID: 0x12345, IDLen: 22, TAC: 0x010203},
	} {
		got, err := ParseTargetID(tid.IE())
		if err != nil || got != tid {
			t.Fatalf("target %+v -> %+v %v", tid, got, err)
		}
	}
	g := ident.GUTI{GUMMEI: ident.GUMMEI{PLMN: plmn, MMEGI: 32769, MMEC: 2}, MTMSI: 0xc0ffee01}
	if got, err := ParseGUTI(GUTI(g)); err != nil || got != g {
		t.Fatalf("guti %+v %v", got, err)
	}
	f := Flags(FlagSGWCI, FlagCFSI, Flag5GSIWK)
	if !HasFlag(f, FlagSGWCI) || !HasFlag(f, FlagCFSI) || !HasFlag(f, Flag5GSIWK) || HasFlag(f, FlagOI) {
		t.Fatalf("flags %x", f.Data)
	}
}

// TestContextTransferHandshake exercises Context Request / Response /
// Acknowledge between two endpoints, including the triggered-reply path.
func TestContextTransferHandshake(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	acked := make(chan *Message, 1)
	var old *Conn
	old, err := Listen("127.0.0.1:0", 3, func(peer *net.UDPAddr, req *Message) *Message {
		if req.Type != ContextRequest {
			return nil
		}
		rsp := New(ContextResponse, 0x77, true, Cause(CauseAccepted), IMSI("001010000000001"), sampleMMContext().IE(0),
			samplePDN().IE(0), FTEID{Interface: IfS10MME, TEID: 0x4242, IPv4: net.IPv4(127, 0, 0, 1)}.IE(0))
		go func() {
			a, err := old.ReplyAwaitAck(ctx, peer, req, rsp)
			if err == nil {
				acked <- a
			}
		}()
		return nil
	}, log)
	if err != nil {
		t.Fatal(err)
	}
	go old.Serve(ctx)
	nw, err := Listen("127.0.0.1:0", 9, nil, log)
	if err != nil {
		t.Fatal(err)
	}
	nw.T3 = 300 * time.Millisecond
	go nw.Serve(ctx)
	g := ident.GUTI{GUMMEI: ident.GUMMEI{PLMN: ident.MustPLMN("001", "01"), MMEGI: 32769, MMEC: 1}, MTMSI: 0x1234}
	req := New(ContextRequest, 0, true, GUTI(g), CompleteRequest(CompleteTAURequest, []byte{0x17, 1, 2, 3, 4, 5, 0x07, 0x48}),
		FTEID{Interface: IfS10MME, TEID: 0x77, IPv4: net.IPv4(127, 0, 0, 1)}.IE(0), U8IE(IERATType, 0, RATTypeEUTRAN))
	rsp, err := nw.Request(ctx, old.LocalAddr(), req)
	if err != nil || rsp.Type != ContextResponse {
		t.Fatalf("context response %v %v", rsp, err)
	}
	mm, err := ParseMMContext(rsp.Find(IEMMContextEPS, 0))
	if err != nil || mm.NCC != 2 {
		t.Fatalf("mm context %+v %v", mm, err)
	}
	nw.Acknowledge(old.LocalAddr(), rsp, New(ContextAcknowledge, 0x4242, true, Cause(CauseAccepted)))
	select {
	case a := <-acked:
		if a.TEID != 0x4242 {
			t.Fatalf("ack TEID %x", a.TEID)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("old endpoint never saw the Context Acknowledge")
	}
	dumpForWireshark(t, req, rsp, New(ContextAcknowledge, 0x4242, true, Cause(CauseAccepted), Flags(FlagSGWCI)),
		New(ForwardRelocationRequest, 0, true, IMSI("001010000000001"),
			FTEID{Interface: IfS10MME, TEID: 0x99, IPv4: net.IPv4(127, 0, 0, 1)}.IE(0), samplePDN().IE(0),
			FTEID{Interface: IfS11SGW, TEID: 0x1000, IPv4: net.IPv4(127, 0, 0, 2)}.IE(1), sampleMMContext().IE(0),
			FContainer(0, ContainerEUTRAN, []byte{0x01, 0x02}), TargetID{Type: TargetMacroENB, PLMN: g.PLMN, ID: 0x1001, TAC: 201}.IE(),
			FCause(0, FCauseRadioNetwork, 16), PLMNID(0, g.PLMN), UETimeZone(0x40, 0), ServingNetwork(g.PLMN)),
		New(IdentificationRequest, 0, true, GUTI(g), CompleteRequest(CompleteAttachRequest, []byte{0x07, 0x41, 0x71}),
			IPAddress(0, net.IPv4(127, 0, 0, 1)), ServingNetwork(g.PLMN)),
		New(ForwardRelocationRequest, 0, true, IMSI("001010000000001"),
			FTEID{Interface: IfS10MME, TEID: 0x99, IPv4: net.IPv4(127, 0, 0, 1)}.IE(0), samplePDN().IE(0),
			sampleMMContext().IE(0), TargetID{Type: TargetGNB, PLMN: g.PLMN, ID: 0x12345, IDLen: 22, TAC: 0x0000c9}.IE()))
}

// dumpForWireshark writes the messages as text2pcap input when
// GTPV2_HEXDUMP names a file, so the encodings can be checked with tshark.
func dumpForWireshark(t *testing.T, msgs ...*Message) {
	path := os.Getenv("GTPV2_HEXDUMP")
	if path == "" {
		return
	}
	var sb strings.Builder
	for _, m := range msgs {
		b := m.Marshal()
		for off := 0; off < len(b); off += 16 {
			fmt.Fprintf(&sb, "%06x", off)
			for _, x := range b[off:min(off+16, len(b))] {
				fmt.Fprintf(&sb, " %02x", x)
			}
			sb.WriteString("\n")
		}
		sb.WriteString("\n")
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}
