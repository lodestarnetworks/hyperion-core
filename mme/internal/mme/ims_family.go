// SPDX-License-Identifier: Apache-2.0
// Adapted from VectorCore MME internal/s1ap/pdn_address_policy.go.
package mme

import (
	"strings"

	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/nas"
)

func imsOrVoice(apn string, qci uint32) bool {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(apn)), ".")
	return name == "ims" || strings.HasPrefix(name, "ims.") || qci == 1 || qci == 2 || qci == 5
}

func (u *UE) admitIMSIPv6(apn string, cfg *diameter.APNConfig, requested uint8, pco []byte, emergency bool) bool {
	path := u.m.cfg.NAS.IMSIPv6PolicyFile
	if path == "" || emergency || apn != "ims" || cfg.QCI != 5 || u.op == nil ||
		u.tai.PLMN != u.op.plmn || !strings.HasPrefix(u.IMSI, u.op.plmn.Prefix()) {
		return false
	}
	matches := requested == nas.PDNIPv6 && cfg.PDNType == diameter.PDNTypeIPv6 ||
		requested == nas.PDNIPv4v6 && cfg.PDNType == diameter.PDNTypeIPv4v6
	return matches && requestsIPv6PCSCF(pco) && imsIPv6PolicyAllows(path, u.IMSI)
}

func validIMSAllocation(requested uint8, addr gtpv2.PAA, allowIPv6 bool) bool {
	v4 := addr.IPv4.To4() != nil && !addr.IPv4.IsUnspecified()
	v6 := addr.IPv6.To16() != nil && addr.IPv6.To4() == nil && !addr.IPv6.IsUnspecified() && addr.PrefixLen == 64
	switch addr.Type {
	case gtpv2.PDNIPv4:
		return v4 && addr.IPv6 == nil && (requested == gtpv2.PDNIPv4 || requested == gtpv2.PDNIPv4v6)
	case gtpv2.PDNIPv6:
		return allowIPv6 && v6 && addr.IPv4 == nil && requested == gtpv2.PDNIPv6
	case gtpv2.PDNIPv4v6:
		return allowIPv6 && v4 && v6 && requested == gtpv2.PDNIPv4v6
	}
	return false
}

func allowsVoiceBearer(p *PDN, qci uint8) bool {
	if qci != 1 && qci != 2 && qci != 5 {
		return true
	}
	if p.Type == gtpv2.PDNIPv4 && p.IPv4.To4() != nil {
		return true
	}
	if qci == 2 || !p.IMSIPv6Allowed || p.APN != "ims" || p.Bearers[p.EBI] == nil || p.Bearers[p.EBI].QoS.QCI != 5 {
		return false
	}
	return validIMSAllocation(p.Type, gtpv2.PAA{Type: p.Type, IPv4: p.IPv4, IPv6: p.IPv6, PrefixLen: p.Prefix}, true)
}
