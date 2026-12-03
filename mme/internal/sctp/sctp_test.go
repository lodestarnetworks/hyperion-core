//go:build linux

package sctp

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestLoopback(t *testing.T) {
	if err := Available(); err != nil {
		t.Skip("kernel SCTP unavailable:", err)
	}
	lo := []net.IP{net.IPv4(127, 0, 0, 1)}
	l, err := Listen(lo, 0, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	port := l.Addr().(*Addr).Port
	done := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		buf := make([]byte, 1500)
		n, info, err := c.ReadMsg(buf)
		if err != nil {
			done <- err
			return
		}
		if info.PPID != PPIDS1AP || info.Stream != 3 {
			t.Errorf("info %+v", info)
		}
		_, err = c.WriteMsg(buf[:n], info.Stream, info.PPID)
		done <- err
	}()
	c, err := Dial(nil, net.IPv4(127, 0, 0, 1), port, Config{}, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if in, out := c.Streams(); in == 0 || out == 0 {
		t.Fatalf("streams %d/%d", in, out)
	}
	msg := []byte{0x00, 0x11, 0x00, 0x2d}
	if _, err := c.WriteMsg(msg, 3, PPIDS1AP); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 100)
	n, info, err := c.ReadMsg(buf)
	if err != nil || !bytes.Equal(buf[:n], msg) || info.PPID != PPIDS1AP {
		t.Fatalf("echo %x %+v %v", buf[:n], info, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
