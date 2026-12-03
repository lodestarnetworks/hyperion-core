package main

import (
	"strings"

	"lodestarnetworks.co.uk/mme/internal/config"
	"lodestarnetworks.co.uk/mme/internal/diameter"
)

// peerApps maps a peer's configured application names to application IDs
// (nil: the peer serves S6a and S13).
func peerApps(pc config.DiameterPeer) []uint32 {
	var out []uint32
	for _, a := range pc.Applications {
		if id, ok := config.DiameterApps[strings.ToLower(a)]; ok {
			out = append(out, id)
		}
	}
	return out
}

// identityApps lists the applications this MME advertises in CER: S6a,
// S13 when the EIR check is on, and every application a peer is configured
// for (SGd, T6a, SLg).
func identityApps(cfg *config.Config) []uint32 {
	apps := []uint32{diameter.AppS6a}
	seen := map[uint32]bool{diameter.AppS6a: true}
	add := func(id uint32) {
		if !seen[id] {
			seen[id] = true
			apps = append(apps, id)
		}
	}
	if cfg.EIR.Enabled {
		add(diameter.AppS13)
	}
	for _, pc := range cfg.Diameter.Peers {
		for _, id := range peerApps(pc) {
			add(id)
		}
	}
	return apps
}
