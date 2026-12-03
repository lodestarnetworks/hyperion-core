package lcsap

import (
	"math"
	"testing"

	"lodestarnetworks.co.uk/mme/internal/ident"
)

func TestLocationRequestRoundTrip(t *testing.T) {
	cell := ident.ECGI{PLMN: ident.MustPLMN("001", "01"), ECI: 0x100101}
	p := New(Initiating, ProcLocationService, Reject).
		Add(IDCorrelationID, Reject, EncCorrelationID(0xdeadbeef)).
		Add(IDLocationType, Reject, EncLocationType(0)).
		Add(IDECGI, Ignore, EncECGI(cell)).
		Add(IDIMSI, Ignore, EncIMSI("001010000000001"))
	q, err := Decode(p.Encode())
	if err != nil || q.Name() != "Location-Request" || len(q.IEs) != 4 {
		t.Fatalf("decode %+v %v", q, err)
	}
	id, err := DecCorrelationID(q.Get(IDCorrelationID))
	if err != nil || id != 0xdeadbeef {
		t.Fatalf("correlation %x %v", id, err)
	}
	c, err := DecECGI(q.Get(IDECGI))
	if err != nil || c != cell {
		t.Fatalf("ECGI %v %v", c, err)
	}
}

func TestEstimateEncodings(t *testing.T) {
	e := Estimate{Latitude: 51.50135, Longitude: -0.14189, Uncertainty: UncertaintyCode(250)}
	got, err := DecGeographicalArea(EncGeographicalArea(e))
	if err != nil || math.Abs(got.Latitude-e.Latitude) > 1e-4 || math.Abs(got.Longitude-e.Longitude) > 1e-4 || got.Uncertainty != e.Uncertainty {
		t.Fatalf("LCS-AP estimate %+v %v", got, err)
	}
	g, ok := ParseGAD(e.GAD())
	if !ok || math.Abs(g.Latitude-e.Latitude) > 1e-4 || math.Abs(g.Longitude-e.Longitude) > 1e-4 || g.Uncertainty != e.Uncertainty {
		t.Fatalf("GAD %+v", g)
	}
	if len(e.GAD()) != 8 || e.GAD()[0] != 0x10 {
		t.Fatalf("GAD shape %x", e.GAD())
	}
	if r := UncertaintyMetres(UncertaintyCode(250)); r < 250 || r > 280 {
		t.Fatalf("uncertainty %.1f m", r)
	}
	s := Estimate{Latitude: -33.8568, Longitude: 151.2153, Uncertainty: -1}
	if g, ok := ParseGAD(s.GAD()); !ok || g.Latitude > -33.85 || g.Longitude < 151.2 {
		t.Fatalf("southern point %+v", g)
	}
}

func TestLPPaECID(t *testing.T) {
	cell := ident.ECGI{PLMN: ident.MustPLMN("001", "01"), ECI: 0x200101}
	req, err := DecodeLPPa(ECIDMeasurementInitiationRequest(7, 3))
	if err != nil || req.Code != LPPaProcECIDInitiation || req.TransactionID != 7 || len(req.IEs) != 3 {
		t.Fatalf("request %+v %v", req, err)
	}
	rsp, err := DecodeLPPa(ECIDMeasurementInitiationResponse(7, 3, 1, cell, 1))
	if err != nil || rsp.Type != Successful {
		t.Fatalf("response %+v %v", rsp, err)
	}
	if c, ok := ECIDServingCell(rsp); !ok || c != cell {
		t.Fatalf("serving cell %v %v", c, ok)
	}
}
