package ha

import (
	"net"
	"testing"
)

func pair(t *testing.T, a, b []byte) (*Conn, *Conn, error, error) {
	t.Helper()
	c1, c2 := net.Pipe()
	type r struct {
		c   *Conn
		err error
	}
	ch := make(chan r, 1)
	go func() { c, err := Handshake(c2, b, false); ch <- r{c, err} }()
	l1, err1 := Handshake(c1, a, true)
	res := <-ch
	if err1 != nil || res.err != nil {
		c1.Close()
		c2.Close()
	}
	return l1, res.c, err1, res.err
}

func TestLinkRoundTrip(t *testing.T) {
	secret := []byte("0123456789abcdef-lab-secret")
	l1, l2, e1, e2 := pair(t, secret, secret)
	if e1 != nil || e2 != nil {
		t.Fatalf("handshake: %v %v", e1, e2)
	}
	defer l1.Close()
	defer l2.Close()
	go func() {
		_ = l1.Send(map[string]any{"t": "put", "imsi": "001010000000001"})
		_ = l2.Send(map[string]any{"t": "hb"})
	}()
	var got map[string]any
	if err := l2.Recv(&got); err != nil || got["imsi"] != "001010000000001" {
		t.Fatalf("recv %v %v", got, err)
	}
	if err := l1.Recv(&got); err != nil || got["t"] != "hb" {
		t.Fatalf("reverse recv %v %v", got, err)
	}
}

func TestLinkWrongSecret(t *testing.T) {
	_, _, e1, e2 := pair(t, []byte("0123456789abcdef-one"), []byte("0123456789abcdef-two"))
	if e1 == nil && e2 == nil {
		t.Fatal("handshake with different secrets succeeded")
	}
}
