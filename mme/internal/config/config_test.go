package config

import "testing"

func TestDefaultValidAndResolve(t *testing.T) {
	c := Default()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	r, err := c.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("auto-detected MME IP %s via %s on %s; S1=%v S11=%s origin=%s",
		r.Detection.IP, r.Detection.Method, r.Detection.Interface, r.S1IPs, r.S11IP, r.OriginHost)
	if r.S11IP == nil || len(r.S1IPs) != 1 || r.OriginRealm != "epc.mnc001.mcc001.3gppnetwork.org" {
		t.Fatalf("resolved %+v", r)
	}
	if !InRanges([]string{"1-100"}, 7) || InRanges([]string{"1-100"}, 101) || !InRanges(nil, 9) {
		t.Fatal("ranges")
	}
}

func TestAdmissionAllows(t *testing.T) {
	open := Admission{}
	if !open.Allows("001010000000001") {
		t.Fatal("an empty allow-list admits everyone")
	}
	a := Admission{IMSIs: []string{"001010000000007", "00101999*"}}
	for imsi, want := range map[string]bool{"001010000000007": true, "001019990000001": true, "001010000000008": false} {
		if a.Allows(imsi) != want {
			t.Fatalf("%s: want %v", imsi, want)
		}
	}
	c := Default()
	c.Admission.IMSIs = []string{"00101x"}
	if c.Validate() == nil {
		t.Fatal("invalid allow-list entry accepted")
	}
}

func TestDiameterSourceAddress(t *testing.T) {
	for _, tc := range []struct {
		source string
		valid  bool
		want   string // resolved source; "" means unbound
	}{
		{"", true, ""},
		{"s11", true, "192.0.2.36"},
		{"S11", true, "192.0.2.36"},
		{"192.0.2.40", true, "192.0.2.40"},
		{"mme.example", false, ""},
	} {
		c := Default()
		c.Network.S1Addresses = []string{"192.0.2.36"}
		c.Network.S11Address = "192.0.2.36"
		c.Diameter.SourceAddress = tc.source
		err := c.Validate()
		if (err == nil) != tc.valid {
			t.Fatalf("source %q: validate error %v, want valid=%v", tc.source, err, tc.valid)
		}
		if !tc.valid {
			continue
		}
		r, err := c.Resolve()
		if err != nil {
			t.Fatal(err)
		}
		if r.Detected {
			t.Fatalf("source %q: fixed addresses reported as detected", tc.source)
		}
		if got := r.DiameterSource; (tc.want == "" && got != nil) || (tc.want != "" && (got == nil || got.String() != tc.want)) {
			t.Fatalf("source %q: resolved %v, want %q", tc.source, got, tc.want)
		}
	}
	if r, err := Default().Resolve(); err != nil || !r.Detected {
		t.Fatalf("default configuration should use detection: %+v %v", r, err)
	}
}
