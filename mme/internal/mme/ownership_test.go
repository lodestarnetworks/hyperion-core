package mme

import "testing"

// An eNodeB may only address UEs whose S1 connection it holds.
func TestS1IDOwnership(t *testing.T) {
	s := newStore()
	a, b := &ENB{}, &ENB{}
	u := &UE{}
	s.bindMME(7, u, a)
	if got, foreign := s.byMMEFrom(7, a); got != u || foreign {
		t.Fatal("the owning eNodeB must reach its UE")
	}
	if got, foreign := s.byMMEFrom(7, b); got != nil || !foreign {
		t.Fatal("another eNodeB must not reach the UE")
	}
	if got, foreign := s.byMMEFrom(8, b); got != nil || foreign {
		t.Fatal("an unknown ID is unknown, not foreign")
	}
	s.bindMME(7, u, b) // X2 handover: the target eNodeB takes the connection over
	if got, _ := s.byMMEFrom(7, b); got != u {
		t.Fatal("ownership should move with the path switch")
	}
	if got, foreign := s.byMMEFrom(7, a); got != nil || !foreign {
		t.Fatal("the source eNodeB no longer owns the UE")
	}
	s.unbindMME(7, &UE{}) // someone else's unbind leaves the binding alone
	if got, _ := s.byMMEFrom(7, b); got != u {
		t.Fatal("unbind by another UE removed the binding")
	}
	s.unbindMME(7, u)
	if got, foreign := s.byMMEFrom(7, b); got != nil || foreign {
		t.Fatal("unbound ID should be unknown")
	}
}
