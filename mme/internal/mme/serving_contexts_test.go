package mme

import (
	"testing"
	"time"
)

func TestEmptyServingContextsIncludesUnpublishedAttach(t *testing.T) {
	m := &MME{ues: newStore()}
	if !m.NoActiveContexts() {
		t.Fatal("empty store refused")
	}
	u := m.ues.create(m)
	if m.NoActiveContexts() || m.ues.count() != 0 || u.Summary() != nil {
		t.Fatal("new attach context must block handoff before publishing its identity")
	}
	u.startTimer(tPurge, time.Hour)
	defer u.stopTimer(tPurge)
	if !u.retainedContext() {
		t.Fatal("completed detach awaiting purge should be eligible")
	}
	u.summary.Store(&UESummary{retainedAfterDetach: u.retainedContext()})
	if !m.NoActiveContexts() {
		t.Fatal("dormant record incorrectly blocks transition")
	}
	u.running = true
	if m.NoActiveContexts() {
		t.Fatal("actor work in progress must block transition")
	}
	u.running = false
	u.q = []event{&evTimer{kind: tPurge}}
	if m.NoActiveContexts() {
		t.Fatal("queued event must be resolved before transition")
	}
	u.q = nil
	u.sms = &smsState{mt: &smsMT{}}
	if u.retainedContext() {
		t.Fatal("outstanding MT SMS treated as dormant")
	}
	u.sms = nil
	u.pdns = []*PDN{{}}
	if u.retainedContext() {
		t.Fatal("PDN treated as dormant")
	}
	u.pdns = nil
	u.emm = emmRegistered
	if u.retainedContext() {
		t.Fatal("registered UE treated as dormant")
	}
	m.ues.remove(u)
	if !m.NoActiveContexts() {
		t.Fatal("removed context still blocks handoff")
	}
}
