package mme

import (
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/mme/internal/diameter"
)

func directTestRequest(end, hop uint32) (*diameter.Identity, *diameter.Message, *diameter.MTRequest) {
	local := &diameter.Identity{OriginHost: "mme.test", OriginRealm: "test"}
	peer := &diameter.Identity{OriginHost: "smsc.test", OriginRealm: "test"}
	req := diameter.MTForwardRequest(peer, "session-1", local.OriginHost, local.OriginRealm, "001010000000001", []byte{0x21}, []byte{0x11}, false)
	req.E2E, req.HBH = end, hop
	mt, err := diameter.ParseTFR(req)
	if err != nil {
		panic(err)
	}
	return local, req, mt
}
func checkMTAnswer(t *testing.T, a *diameter.Message, hop, end, result uint32) {
	t.Helper()
	if a.HBH != hop || a.E2E != end || a.IsRequest() || a.Find(diameter.AVPResultCode, 0).Uint32() != result {
		t.Fatalf("unexpected answer for hop %d, end %d result %d: %#v", hop, end, result, a)
	}
}
func TestDirectMTCoalescesInFlightAndReplaysForRequestingHop(t *testing.T) {
	var cache directMTCache
	var delivered atomic.Int32
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	deliver := func(_ *diameter.MTRequest, direct bool) diameter.MTOutcome {
		delivered.Add(1)
		if !direct {
			t.Error("unscoped delivery")
		}
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return diameter.MTOutcome{Code: diameter.Success, Report: []byte{1, 7}, Absent: -1, FailureCause: -1}
	}
	call := func(end, hop uint32) *diameter.Message {
		id, req, mt := directTestRequest(end, hop)
		return cache.answer(id, req, "smsc.test", mt, deliver)
	}
	a, b := make(chan *diameter.Message, 1), make(chan *diameter.Message, 1)
	go func() { a <- call(27, 1) }()
	<-entered
	go func() { b <- call(27, 2) }()
	defer func() {
		if delivered.Load() != 3 {
			t.Errorf("delivery invocations: %d", delivered.Load())
		}
	}()
	until := time.Now().Add(time.Second)
	for {
		cache.mu.Lock()
		n := cache.entries[directMTKey{"smsc.test", 27}].waiters
		cache.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(until) {
			close(release)
			t.Fatal("duplicate did not wait on first delivery")
		}
		time.Sleep(time.Millisecond)
	}
	id, req, mt := directTestRequest(27, 3)
	req.Find(diameter.AVPSMRPUI, diameter.Vendor3GPP).Data = []byte{0x12}
	mt, _ = diameter.ParseTFR(req)
	checkMTAnswer(t, cache.answer(id, req, "smsc.test", mt, deliver), 3, 27, diameter.UnableToComply)
	close(release)
	checkMTAnswer(t, <-a, 1, 27, diameter.Success)
	checkMTAnswer(t, <-b, 2, 27, diameter.Success)
	ans := call(27, 4)
	checkMTAnswer(t, ans, 4, 27, diameter.Success)
	if v := ans.Find(diameter.AVPSMRPUI, diameter.Vendor3GPP); v == nil || len(v.Data) != 2 {
		t.Fatal("cached RP report missing")
	}
	if delivered.Load() != 1 {
		t.Fatalf("duplicate delivered %d times", delivered.Load())
	}
	checkMTAnswer(t, call(28, 5), 5, 28, diameter.Success)
	cache.mu.Lock()
	cache.entries[directMTKey{"smsc.test", 27}].expires = time.Now().Add(-time.Second)
	cache.mu.Unlock()
	checkMTAnswer(t, call(27, 6), 6, 27, diameter.Success)
}
func TestDirectMTBoundsAndIdentityConflicts(t *testing.T) {
	c := directMTCache{entries: make(map[directMTKey]*directMTEntry)}
	for i := uint32(0); i < directMTLimit; i++ {
		c.entries[directMTKey{"smsc.test", i}] = &directMTEntry{done: make(chan struct{})}
	}
	id, req, mt := directTestRequest(directMTLimit, 8)
	fail := func(*diameter.MTRequest, bool) diameter.MTOutcome {
		t.Fatal("unexpected delivery")
		return diameter.MTOutcome{}
	}
	checkMTAnswer(t, c.answer(id, req, "smsc.test", mt, fail), 8, directMTLimit, diameter.TooBusy)
	f, _ := directMTFingerprint(req, mt)
	key := directMTKey{"smsc.test", directMTLimit - 1}
	c.entries[key].fingerprint = f
	c.entries[key].waiters = directMTWaiterLimit
	req.E2E = key.end
	checkMTAnswer(t, c.answer(id, req, "smsc.test", mt, fail), 8, key.end, diameter.TooBusy)
	c.entries[key].expires = time.Now().Add(time.Minute)
	for _, f := range []func(*diameter.Message){
		func(r *diameter.Message) { r.Find(diameter.AVPSessionID, 0).Data = []byte("other") },
		func(r *diameter.Message) { r.Find(diameter.AVPUserName, 0).Data = []byte("001010000000002") },
		func(r *diameter.Message) { r.Add(diameter.Octets(3324, diameter.Vendor3GPP, []byte{1})) },
		func(r *diameter.Message) { r.Add(diameter.Str(diameter.AVPUserName, 0, "second-user")) },
	} {
		_, r, mt := directTestRequest(key.end, 8)
		f(r)
		checkMTAnswer(t, c.answer(id, r, "smsc.test", mt, fail), 8, key.end, diameter.UnableToComply)
	}
}
func TestDirectMTUnknownAndRegistrationStates(t *testing.T) {
	u := servingPolicyUE(t)
	_, _, mt := directTestRequest(10, 1)
	if o := u.m.deliverMT(mt, true); o.Code != 5550 || !o.Experimental || o.Absent != -1 {
		t.Fatalf("missing IMSI: %+v", o)
	}
	if o := u.m.deliverMT(mt, false); o.Code != 5001 || !o.Experimental {
		t.Fatalf("default profile changed: %+v", o)
	}
	u.emm = emmRegistered
	u.m.ues.setIMSI(u, mt.IMSI)
	for _, tc := range []struct {
		direct   bool
		expected uint32
	}{{true, diameter.ErrorAbsentUser}, {false, diameter.ErrorFacilityNotSupported}} {
		done := make(chan diameter.MTOutcome, 1)
		u.onMTSMS(&evMTSMS{req: mt, direct: tc.direct, done: done})
		o := <-done
		if o.Code != tc.expected || !o.Experimental || o.Absent != -1 {
			t.Fatalf("unregistered: %+v", o)
		}
	}
	u.smsReg = true
	u.m.ues.setIMSI(&UE{}, mt.IMSI)
	done := make(chan diameter.MTOutcome, 1)
	u.onMTSMS(&evMTSMS{req: mt, direct: true, done: done})
	if o := <-done; o.Code != 5550 || !o.Experimental {
		t.Fatalf("replaced UE owner: %+v", o)
	}

}
