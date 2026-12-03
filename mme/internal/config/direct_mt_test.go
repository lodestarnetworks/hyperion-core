package config

import (
	"strings"
	"testing"
)

func TestDirectMTReplayRequiresOneExplicitMatchingSGdPeer(t *testing.T) {
	c := Default()
	c.SMS.Mode = "sgd"
	c.SMS.DirectMTReplay = true
	c.SMS.SMSCHost = "smsc.test"
	c.SMS.SMSCRealm = "test"
	peer := DiameterPeer{Name: "smsc", Address: "127.0.0.1:3875", Transport: "tcp", Host: "smsc.test", Realm: "test", Applications: []string{"sgd"}}
	for _, tc := range []struct {
		name  string
		peers []DiameterPeer
		bad   bool
	}{
		{"missing", nil, true},
		{"matching", []DiameterPeer{peer}, false},
		{"ambiguous", []DiameterPeer{peer, peer}, true},
		{"wrong application", []DiameterPeer{{Host: peer.Host, Realm: peer.Realm, Applications: []string{"s6a"}}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c.Diameter.Peers = tc.peers
			err := c.Validate()
			found := err != nil && strings.Contains(err.Error(), "direct_mt_replay")
			if found != tc.bad {
				t.Fatalf("validation: %v", err)
			}
		})
	}
}
