package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/nas"
)

type nativePDN struct {
	APN     string `json:"apn"`
	EBI     uint8  `json:"linked_ebi"`
	MMETEID uint32 `json:"mme_teid"`
	SGWTEID uint32 `json:"sgw_teid"`
}

func nativeInventory() ([]nativePDN, error) {
	client := http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://127.0.0.1:18882/s11-drain/v1/sessions")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("inventory HTTP %d", resp.StatusCode)
	}
	var inventory struct {
		Total    int         `json:"total"`
		Sessions []nativePDN `json:"sessions"`
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&inventory)
	if err != nil {
		return nil, err
	}
	if inventory.Total != len(inventory.Sessions) {
		return nil, fmt.Errorf("inventory count mismatch")
	}
	return inventory.Sessions, nil
}

func TestNativeGatewayPDNs(t *testing.T) {
	policy := os.Getenv("NATIVE_GATEWAY_LAB")
	if policy != "open" && policy != "closed" {
		t.Skip("requires the isolated native gateway fixture")
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	enb, err := dialENB(net.ParseIP("10.200.10.2"), 36412, "qualification", 1, ident.MustPLMN("001", "01"), 1, net.ParseIP("10.200.40.2"), log)
	if err != nil {
		t.Fatal(err)
	}
	defer enb.close()
	ue := newUE(imsiN("00101", 1), key(testK), key(testOPc))
	if err := ue.attach(enb, "internet"); err != nil {
		t.Fatal(err)
	}
	if ue.pdnEBI != 5 {
		t.Fatalf("unexpected Internet EBI %d", ue.pdnEBI)
	}
	options := &nas.PCO{}
	options.Add(nas.PCOPCSCFv6, nil)
	options.Add(nas.PCODNSv6, nil)
	act, err := ue.pdnConnectFamily("ims", nas.PDNIPv4v6, options)
	if err != nil {
		t.Fatal(err)
	}
	if act.EBI != 6 {
		t.Fatalf("unexpected IMS EBI %d", act.EBI)
	}
	family, ipv4, iid := nas.DecodePDNAddress(act.Get(nas.FPDNAddress))
	pco, _ := nas.ParsePCO(act.Get(nas.FPCO))
	pcscf := false
	if pco != nil {
		for _, opt := range pco.Items {
			if opt.ID == nas.PCOPCSCFv6 && len(opt.Data) == net.IPv6len {
				pcscf = true
			}
		}
	}
	dual := policy == "open"
	if ipv4 == nil || (dual && (family != nas.PDNIPv4v6 || len(iid) != 8 || !pcscf)) || (!dual && (family != nas.PDNIPv4 || len(iid) != 0 || pcscf)) {
		t.Fatalf("wrong IMS assignment for %s policy: family=%d IPv4=%v IPv6 IID bytes=%d IPv6 P-CSCF=%v", policy, family, ipv4 != nil, len(iid), pcscf)
	}
	rows, err := nativeInventory()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected two native PDNs, got %d", len(rows))
	}
	byAPN := map[string]nativePDN{}
	for _, row := range rows {
		byAPN[row.APN] = row
	}
	inet, ims := byAPN["internet"], byAPN["ims"]
	if inet.EBI != 5 || ims.EBI != 6 || ims.MMETEID == 0 || ims.SGWTEID == 0 || inet.MMETEID != ims.MMETEID || inet.SGWTEID != ims.SGWTEID {
		t.Fatal("wrong APN, EBI or S11 control tunnel ownership")
	}
	if err := ue.detach(); err != nil {
		t.Fatal(err)
	}
	end := time.Now().Add(3 * time.Second)
	for {
		rows, err = nativeInventory()
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("%d PDNs remain after detach", len(rows))
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("Internet EBI 5, IMS EBI 6, shared S11 control TEIDs. IMS policy %s, NAS family %d, IPv6 P-CSCF %v. Final native PDNs 0.", policy, family, pcscf)
}
