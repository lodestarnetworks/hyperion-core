package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/nas"
	"log/slog"
	"net"
	"os"
	"testing"
	"time"
)

func TestNativeGMLCPositioning(t *testing.T) {
	if os.Getenv("NATIVE_GNSS_LAB") != "1" {
		t.Skip("isolated integration fixture")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	const app = 16777291
	route := &diameter.Identity{OriginHost: "hss.localdomain", OriginRealm: "localdomain", HostIPs: []net.IP{net.ParseIP("127.0.0.1")}, Apps: []uint32{app}}
	l, e := net.Listen("tcp", "127.0.0.1:13869")
	if e != nil {
		t.Fatal(e)
	}
	const serving = "mme.localdomain"
	subscriber := imsiN("00101", 1)
	go diameter.Serve(ctx, l, route, func(_ *diameter.Conn, m *diameter.Message) *diameter.Message {
		if m.Code != 8388622 || m.App != app || m.Find(diameter.AVPUserName, 0).String() != subscriber {
			return m.Answer(diameter.UnableToComply)
		}
		fmt.Println("Synthetic SLh route answer")
		r := diameter.AnswerFor(route, m, app, diameter.Success, false)
		r.Add(diameter.Str(diameter.AVPUserName, 0, subscriber), diameter.Group(diameter.AVPServingNode, diameter.Vendor3GPP, diameter.Str(diameter.AVPMMEName, diameter.Vendor3GPP, serving), diameter.Str(diameter.AVPMMERealm, diameter.Vendor3GPP, "localdomain")))
		return r
	}, log)
	sgw, e := newSGW("10.200.10.1:2123", log)
	if e != nil {
		t.Fatal(e)
	}
	go sgw.serve(ctx)
	enb, e := dialENB(net.ParseIP("10.200.10.2"), 36412, "gnss-fixture", 1, ident.MustPLMN("001", "01"), 1, net.ParseIP("127.0.1.1"), log)
	if e != nil {
		t.Fatal(e)
	}
	defer enb.close()
	u := newUE(subscriber, key(testK), key(testOPc))
	u.netCap = append(append([]byte(nil), ueNetCap...), 0x08)
	if e = u.attach(enb, "internet"); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile("ue-ready", []byte("ready"), 0600); e != nil {
		t.Fatal(e)
	}
	u.timeout = 12 * time.Second
	var corr []byte
	// The independent TS 37.355 encoder in scripts/native-qualification/location
	// generated the UE replies. Compare each native request before responding.
	for i, step := range [][2]string{{"9000002100", "9001082100003a00"}, {"90022060000080", "900328610500000100000099000000a002"}} {
		dl, e := u.protectedCommand(nas.DLGenericNASTransport)
		if e != nil {
			t.Fatal(e)
		}
		typ, _ := dl.U8(nas.FGenericType)
		payload := dl.Get(nas.FGenericContainer)
		routeID := dl.Get(nas.FAdditionalInfo)
		if typ != 1 || len(routeID) != 4 || (i > 0 && !bytes.Equal(routeID, corr)) || hex.EncodeToString(payload) != step[0] {
			t.Fatalf("unexpected synthetic LPP step %d, type=%d routeLen=%d frame=%x", i, typ, len(routeID), payload)
		}
		corr = routeID
		raw, _ := hex.DecodeString(step[1])
		reply := nas.NewEMM(nas.ULGenericNASTransport).SetU8(nas.FGenericType, 1).Set(nas.FGenericContainer, raw).Set(nas.FAdditionalInfo, corr)
		if e = u.sendUL(reply, nas.SHTIntegrityCiphered); e != nil {
			t.Fatal(e)
		}
		fmt.Printf("Protected radio LPP exchange step %d completed\n", i+1)
	}

	time.Sleep(350 * time.Millisecond)
	if e = u.detach(); e != nil {
		t.Fatal(e)
	}
}
