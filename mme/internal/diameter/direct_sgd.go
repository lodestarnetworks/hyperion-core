package diameter

import (
	"slices"
	"strings"
)

// admitDirectSMSC records the configured outbound peer separately from the
// informational peer fields. Incoming CERs cannot grant this admission.
func (c *Conn) admitDirectSMSC(p *Peer, cer, cea *Message) {
	if !p.serves(AppSGd) || p.cfg.Host == "" || p.cfg.Realm == "" ||
		cea.IsRequest() || cea.Code != CmdCER || cea.App != AppCommon ||
		cea.HBH != cer.HBH || cea.E2E != cer.E2E || cea.Result() != nil ||
		!matchesIdentity(cea, p.cfg.Host, p.cfg.Realm) || !slices.Contains(c.PeerApps, AppSGd) {
		return
	}
	c.directSMSCDestination.Store(&Destination{Host: p.cfg.Host, Realm: p.cfg.Realm})
}

// DirectMTOrigin binds a TFR to the admitted direct TCP/SCTP peer, the
// advertised origin, and the local destination. Diameter realm routing can
// legitimately omit Destination-Host.
func (c *Conn) DirectMTOrigin(host, realm string, req *Message) bool {
	if c == nil || req == nil {
		return false
	}
	peer := c.directSMSCDestination.Load()
	if peer == nil || !strings.EqualFold(host, peer.Host) || !strings.EqualFold(realm, peer.Realm) ||
		!matchesIdentity(req, peer.Host, peer.Realm) || !matchesAVP(req, AVPDestinationRealm, c.id.OriginRealm) {
		return false
	}
	return len(req.FindAll(AVPDestinationHost, 0)) == 0 || matchesAVP(req, AVPDestinationHost, c.id.OriginHost)
}
