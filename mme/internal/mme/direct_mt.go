package mme

import (
	"crypto/sha256"
	"encoding/binary"
	"sync"
	"time"

	"lodestarnetworks.co.uk/mme/internal/diameter"
)

const (
	directMTLifetime    = 2 * time.Minute
	directMTLimit       = 1024
	directMTWaiterLimit = 32
)

type directMTKey struct {
	origin string
	end    uint32
}

type directMTEntry struct {
	fingerprint [sha256.Size]byte
	done        chan struct{}
	waiters     int
	expires     time.Time
	outcome     diameter.MTOutcome
}

type directMTCache struct {
	mu      sync.Mutex
	entries map[directMTKey]*directMTEntry
}

// Include the unicast recipient, session, payload, addressing and optional
// SGd transaction parameters. Routing AVPs, hop IDs and the T-bit may vary
// across retransmissions. Reject duplicate singleton AVPs.
func directMTFingerprint(req *diameter.Message, mt *diameter.MTRequest) ([sha256.Size]byte, bool) {
	var digest [sha256.Size]byte
	if len(mt.SC) == 0 || len(mt.TPDU) > 200 || req.Find(diameter.AVPSessionID, 0).String() == "" {
		return digest, false
	}
	hash := sha256.New()
	attrs := [...]struct{ code, vendor uint32 }{
		{diameter.AVPSessionID, 0}, {diameter.AVPUserName, 0}, {diameter.AVPSCAddress, diameter.Vendor3GPP},
		{diameter.AVPSMRPUI, diameter.Vendor3GPP}, {diameter.AVPSMRPMTI, diameter.Vendor3GPP},
		{diameter.AVPTFRFlags, diameter.Vendor3GPP}, {diameter.AVPSMDeliveryTimer, diameter.Vendor3GPP},
		{3324, diameter.Vendor3GPP}, // SMSMI-Correlation-ID
		{diameter.AVPMMENumberForMTSMS, diameter.Vendor3GPP},
	}
	var size [4]byte
	for _, attr := range attrs {
		avs := req.FindAll(attr.code, attr.vendor)
		switch len(avs) {
		case 0:
			hash.Write([]byte{0})
		case 1:
			hash.Write([]byte{1})
			binary.BigEndian.PutUint32(size[:], uint32(len(avs[0].Data)))
			hash.Write(size[:])
			hash.Write(avs[0].Data)
		default:
			return digest, false
		}
	}
	copy(digest[:], hash.Sum(nil))
	return digest, true
}

func (c *directMTCache) answer(id *diameter.Identity, req *diameter.Message, origin string, mt *diameter.MTRequest, deliver func(*diameter.MTRequest, bool) diameter.MTOutcome) *diameter.Message {
	fingerprint, ok := directMTFingerprint(req, mt)
	if !ok {
		return diameter.AnswerFor(id, req, diameter.AppSGd, diameter.UnableToComply, false)
	}
	key := directMTKey{origin: origin, end: req.E2E}
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[directMTKey]*directMTEntry)
	}
	now := time.Now()
	if existing := c.entries[key]; existing != nil {
		switch {
		case !existing.expires.IsZero() && !now.Before(existing.expires):
			delete(c.entries, key)
		case existing.fingerprint != fingerprint:
			c.mu.Unlock()
			return diameter.AnswerFor(id, req, diameter.AppSGd, diameter.UnableToComply, false)
		case !existing.expires.IsZero():
			result := existing.outcome
			c.mu.Unlock()
			return diameter.AnswerTFR(id, req, result)
		case existing.waiters >= directMTWaiterLimit:
			c.mu.Unlock()
			return diameter.AnswerFor(id, req, diameter.AppSGd, diameter.TooBusy, false)
		default:
			existing.waiters++
			c.mu.Unlock()
			<-existing.done
			return diameter.AnswerTFR(id, req, existing.outcome)
		}
	}
	if len(c.entries) >= directMTLimit {
		for k, e := range c.entries {
			if !e.expires.IsZero() && !now.Before(e.expires) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= directMTLimit {
			c.mu.Unlock()
			return diameter.AnswerFor(id, req, diameter.AppSGd, diameter.TooBusy, false)
		}
	}
	e := &directMTEntry{fingerprint: fingerprint, done: make(chan struct{})}
	c.entries[key] = e
	c.mu.Unlock()
	result := deliver(mt, true)
	// Save only the result. Each answer uses the requesting hop, end-to-end
	// ID and session, including when the first answer's transport failed.
	result.Report = append([]byte(nil), result.Report...)
	result.Diagnostic = append([]byte(nil), result.Diagnostic...)
	c.mu.Lock()
	e.outcome = result
	e.expires = time.Now().Add(directMTLifetime)
	close(e.done)
	time.AfterFunc(directMTLifetime, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.entries[key] == e {
			delete(c.entries, key)
		}
	})
	c.mu.Unlock()
	return diameter.AnswerTFR(id, req, result)
}
