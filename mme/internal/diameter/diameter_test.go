package diameter_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"testing"
	"time"

	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/hss"
	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/sec"
)

func TestCodecRoundTrip(t *testing.T) {
	m := diameter.NewRequest(diameter.CmdAIR, diameter.AppS6a, true).Add(
		diameter.Str(diameter.AVPSessionID, 0, "mme;1;2"),
		diameter.Group(diameter.AVPRequestedEUTRANAuthInfo, diameter.Vendor3GPP,
			diameter.U32(diameter.AVPNumberOfRequestedVectors, diameter.Vendor3GPP, 1)),
		diameter.Octets(diameter.AVPVisitedPLMNID, diameter.Vendor3GPP, []byte{0, 0xf1, 0x10}))
	b := m.Marshal()
	if len(b)%4 != 0 {
		t.Fatal("not padded")
	}
	p, err := diameter.Parse(b)
	if err != nil || p.Code != diameter.CmdAIR || len(p.AVPs) != 3 {
		t.Fatalf("parse %+v %v", p, err)
	}
	g := p.Find(diameter.AVPRequestedEUTRANAuthInfo, diameter.Vendor3GPP).Children()
	if diameter.Find(g, diameter.AVPNumberOfRequestedVectors, diameter.Vendor3GPP).Uint32() != 1 {
		t.Fatal("grouped child")
	}
	if !bytes.Equal(p.Find(diameter.AVPVisitedPLMNID, diameter.Vendor3GPP).Data, []byte{0, 0xf1, 0x10}) {
		t.Fatal("octets")
	}
}

// TestS6aOverTCP runs the MME S6a client against the lab HSS over a
// real TCP Diameter connection, including CER/CEA and re-synchronisation.
func TestS6aOverTCP(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	hssID := &diameter.Identity{OriginHost: "hss.test", OriginRealm: "epc.mnc001.mcc001.3gppnetwork.org", ProductName: "test-hss", Apps: []uint32{diameter.AppS6a}}
	h, err := hss.Open(filepath.Join(t.TempDir(), "subs.json"), hssID, log)
	if err != nil {
		t.Fatal(err)
	}
	const imsi = "001010000000001"
	if err := h.Put(hss.Subscriber{IMSI: imsi, K: "465b5ce8b199b49faa5f0a2ee238a6bc", OPc: "cd63cb71954a9f4e48a5994e37a02baf",
		MSISDN: "447700900001", APNs: []hss.APN{{Name: "internet", PDNType: "ipv4", QCI: 9, ARP: 8}, {Name: "ims", QCI: 5, ARP: 1}}}); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go diameter.Serve(ctx, ln, hssID, h.Handler(), log)

	mmeID := &diameter.Identity{OriginHost: "mme.test", OriginRealm: "epc.mnc001.mcc001.3gppnetwork.org", ProductName: "hyperion-mme", Apps: []uint32{diameter.AppS6a}}
	peer := diameter.NewPeer(diameter.PeerConfig{Name: "hss", Address: ln.Addr().String()}, mmeID, nil, log)
	go peer.Run(ctx)
	deadline := time.Now().Add(3 * time.Second)
	for peer.Current() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if peer.Current() == nil {
		t.Fatalf("peer not open: %+v", peer.Status())
	}
	s6a := diameter.NewS6a(diameter.NewRouter(log, peer), mmeID)
	plmn := ident.MustPLMN("001", "01")
	dst := diameter.Destination{Realm: plmn.Realm()}
	rctx, rcancel := context.WithTimeout(ctx, 2*time.Second)
	defer rcancel()
	vecs, err := s6a.AuthenticationInformation(rctx, imsi, plmn, 1, nil, dst)
	if err != nil || len(vecs) != 1 {
		t.Fatalf("AIR: %v", err)
	}
	// UE side check with the same keys.
	k, opc := []byte{0x46, 0x5b, 0x5c, 0xe8, 0xb1, 0x99, 0xb4, 0x9f, 0xaa, 0x5f, 0x0a, 0x2e, 0xe2, 0x38, 0xa6, 0xbc},
		[]byte{0xcd, 0x63, 0xcb, 0x71, 0x95, 0x4a, 0x9f, 0x4e, 0x48, 0xa5, 0x99, 0x4e, 0x37, 0xa0, 0x2b, 0xaf}
	m, _ := sec.NewMilenage(k, opc)
	res, ck, ik, _, err := m.UEAuthenticate(vecs[0].RAND, vecs[0].AUTN, nil, [6]byte{})
	if err != nil || !bytes.Equal(res, vecs[0].XRES) {
		t.Fatalf("UE auth: %v", err)
	}
	var sqnAK [6]byte
	copy(sqnAK[:], vecs[0].AUTN[:6])
	if !bytes.Equal(sec.KASME(ck[:], ik[:], plmn[:], sqnAK[:]), vecs[0].KASME) {
		t.Fatal("KASME mismatch between HSS and UE")
	}
	// Resync: UE claims a much higher SQN.
	sqnMS := [6]byte{0, 0, 0, 0, 0x40, 0}
	_, _, _, auts, err := m.UEAuthenticate(vecs[0].RAND, vecs[0].AUTN, func([6]byte) bool { return false }, sqnMS)
	if err != sec.ErrSyncFailure {
		t.Fatal("expected sync failure")
	}
	vecs2, err := s6a.AuthenticationInformation(rctx, imsi, plmn, 1, append(append([]byte{}, vecs[0].RAND...), auts...), dst)
	if err != nil {
		t.Fatalf("resync AIR: %v", err)
	}
	ak := [6]byte{}
	_, _, _, ak = m.F2345(vecs2[0].RAND)
	newSQN := make([]byte, 6)
	for i := range newSQN {
		newSQN[i] = vecs2[0].AUTN[i] ^ ak[i]
	}
	if !bytes.Equal(newSQN, []byte{0, 0, 0, 0, 0x40, 0x20}) {
		t.Fatalf("SQN after resync %x", newSQN)
	}
	sub, err := s6a.UpdateLocation(rctx, imsi, plmn, diameter.ULRS6aIndicator|diameter.ULRInitialAttach, "3534490123456701", dst)
	if err != nil {
		t.Fatalf("ULR: %v", err)
	}
	if sub.MSISDN != "447700900001" || len(sub.APNs) != 2 || sub.DefaultAPN().Name != "internet" || sub.FindAPN("IMS").QCI != 5 {
		t.Fatalf("subscription %+v", sub)
	}
	if _, err := s6a.AuthenticationInformation(rctx, "001019999999999", plmn, 1, nil, dst); err == nil {
		t.Fatal("unknown user accepted")
	} else if re, ok := err.(*diameter.ResultError); !ok || re.Code != diameter.ErrorUserUnknown {
		t.Fatalf("unexpected error %v", err)
	}
}
