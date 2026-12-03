package mme

import (
	"errors"
	"fmt"
	"testing"

	"lodestarnetworks.co.uk/mme/internal/nas"
)

// A PDN CONNECTIVITY REJECT caused by APN congestion carries T3396; other
// rejects do not.
func TestAPNCongestionBackoff(t *testing.T) {
	u := servingPolicyUE(t)
	u.m.cfg.NAS.T3346MinMin, u.m.cfg.NAS.T3346MaxMin = 20, 20
	rej := func(err error) *nas.Message {
		return u.withAPNBackoff(nas.NewESM(nas.PDNConnectivityRej, 0, 1).SetU8(nas.FESMCause, nas.ESMInsufficientResources), err)
	}
	congested := fmt.Errorf("create session: %w", &procErr{esm: nas.ESMInsufficientResources, msg: "APN congestion", apnCongested: true})
	got := rej(congested).Get(nas.FBackoffTimer)
	if len(got) != 1 || got[0] != nas.GPRSTimer3(20*60e9) {
		t.Fatalf("T3396 %x, want 20 minutes", got)
	}
	for _, err := range []error{nil, errors.New("timeout"), &procErr{esm: nas.ESMUnknownAPN, msg: "unknown APN"}} {
		if rej(err).Get(nas.FBackoffTimer) != nil {
			t.Fatalf("back-off added for %v", err)
		}
	}
}
