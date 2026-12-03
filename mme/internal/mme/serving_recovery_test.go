package mme

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"lodestarnetworks.co.uk/mme/internal/nas"
)

func TestColdRecoveryCounter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s11-recovery-counter")
	if _, err := advanceServingRecoveryCounter(path); err == nil {
		t.Fatal("missing incumbent state")
	}
	for _, tc := range []struct {
		record string
		want   uint8
		valid  bool
	}{
		{"68\n", 69, true}, {"255\n", 0, true}, {"bogus\n", 0, false}, {"0              trailing", 0, false}, {"256", 0, false},
	} {
		if err := os.WriteFile(path, []byte(tc.record), 0600); err != nil {
			t.Fatal(err)
		}
		val, err := advanceServingRecoveryCounter(path)
		if (err == nil) != tc.valid || val != tc.want {
			t.Fatalf("read %q: %d, %v", tc.record, val, err)
		}
		if !tc.valid {
			data, _ := os.ReadFile(path)
			if string(data) != tc.record {
				t.Fatal("invalid state overwritten")
			}
		}
	}
	lock, err := os.OpenFile(path+".lock", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if _, err := advanceServingRecoveryCounter(path); err == nil {
		t.Fatal("accepted concurrent counter owner")
	}
}

func TestReactivationMatchesProtectedCurrentBearer(t *testing.T) {
	ack := &evNAS{msg: nas.NewESM(nas.DeactBearerAcc, 6, 0), integrity: true, count: 0}
	if !validReactivationAck(ack, 0xffffff, false, 6) {
		t.Fatal("fresh count after wrap")
	}
	ack.integrity = false
	if validReactivationAck(ack, 0, false, 6) {
		t.Fatal("unprotected response")
	}
	ack.integrity = true
	if validReactivationAck(ack, 1, false, 6) || validReactivationAck(ack, 0, false, 7) || validReactivationAck(ack, 0, true, 6) {
		t.Fatal("stale or unrelated accept")
	}
	ack.msg = nas.NewEMM(nas.DetachAccept)
	if !validReactivationAck(ack, 0, true, 6) {
		t.Fatal("detach not accepted")
	}
}
