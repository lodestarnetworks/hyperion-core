package config

import "testing"

func TestGMLCListenerRequiresExplicitPrivatePeer(t *testing.T) {
	c := Default()
	c.LCS = LCS{Enabled: true, SLgListen: "127.0.0.2:3868", GMLCPeerIP: "127.0.0.1", GMLCHost: "gmlc.example", GMLCRealm: "example", ESMLC: "127.0.0.1:9082", ESMLCSource: "127.0.0.2"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	valid := c.LCS
	for name, edit := range map[string]func(*LCS){
		"wildcard":            func(l *LCS) { l.SLgListen = ":3868" },
		"unrestricted source": func(l *LCS) { l.GMLCPeerIP = "0.0.0.0" },
		"host missing":        func(l *LCS) { l.GMLCHost = "" },
		"realm missing":       func(l *LCS) { l.GMLCRealm = "" },
		"invalid SLS source":  func(l *LCS) { l.ESMLCSource = "not-an-IP" },
	} {
		t.Run(name, func(t *testing.T) {
			c.LCS = valid
			edit(&c.LCS)
			if err := c.Validate(); err == nil {
				t.Fatal("incomplete config accepted")
			}
		})
	}
}
