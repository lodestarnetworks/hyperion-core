// Package gtpu is a minimal GTP-U (3GPP TS 29.281) endpoint used by the MME
// for S11-U, the user plane of the control plane CIoT EPS optimisation:
// G-PDU encapsulation, echo and error indication.
package gtpu

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"sync/atomic"
)

// Port is the GTP-U UDP port.
const Port = 2152

// Message types.
const (
	EchoRequest     uint8 = 1
	EchoResponse    uint8 = 2
	ErrorIndication uint8 = 26
	EndMarker       uint8 = 254
	GPDU            uint8 = 255
)

// Handler receives the payload of a G-PDU addressed to a local TEID.
type Handler func(teid uint32, payload []byte, from *net.UDPAddr)

// Conn is a GTP-U endpoint.
type Conn struct {
	pc      *net.UDPConn
	handler Handler
	log     *slog.Logger
	seq     atomic.Uint32
	Rx, Tx  atomic.Uint64
}

// Listen opens a GTP-U endpoint on addr ("ip:port").
func Listen(addr string, h Handler, log *slog.Logger) (*Conn, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	pc, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	_ = pc.SetReadBuffer(4 << 20)
	return &Conn{pc: pc, handler: h, log: log}, nil
}

// LocalAddr returns the bound address.
func (c *Conn) LocalAddr() *net.UDPAddr { return c.pc.LocalAddr().(*net.UDPAddr) }

// Encap builds a G-PDU.
func Encap(teid uint32, payload []byte) []byte {
	b := make([]byte, 8, 8+len(payload))
	b[0] = 0x30 // version 1, PT=1, no optional fields
	b[1] = GPDU
	binary.BigEndian.PutUint16(b[2:], uint16(len(payload)))
	binary.BigEndian.PutUint32(b[4:], teid)
	return append(b, payload...)
}

// ErrMalformed reports an undecodable packet.
var ErrMalformed = errors.New("gtpu: malformed packet")

// Parse returns the message type, TEID and payload of a GTP-U packet.
func Parse(b []byte) (uint8, uint32, []byte, error) {
	if len(b) < 8 || b[0]>>5 != 1 {
		return 0, 0, nil, ErrMalformed
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if 8+n > len(b) {
		return 0, 0, nil, ErrMalformed
	}
	off := 8
	if b[0]&0x07 != 0 { // sequence number, N-PDU number or extension header
		if n < 4 {
			return 0, 0, nil, ErrMalformed
		}
		off = 12
		for ext := b[11]; ext != 0; {
			if off >= 8+n {
				return 0, 0, nil, ErrMalformed
			}
			l := int(b[off]) * 4
			if l == 0 || off+l > 8+n {
				return 0, 0, nil, ErrMalformed
			}
			ext = b[off+l-1]
			off += l
		}
	}
	return b[1], binary.BigEndian.Uint32(b[4:]), b[off : 8+n], nil
}

// Send transmits a G-PDU.
func (c *Conn) Send(to *net.UDPAddr, teid uint32, payload []byte) error {
	_, err := c.pc.WriteToUDP(Encap(teid, payload), to)
	if err == nil {
		c.Tx.Add(1)
	}
	return err
}

// Serve runs the receive loop until ctx ends.
func (c *Conn) Serve(ctx context.Context) {
	go func() {
		<-ctx.Done()
		c.pc.Close()
	}()
	buf := make([]byte, 65535)
	for {
		n, from, err := c.pc.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		t, teid, payload, err := Parse(buf[:n])
		if err != nil {
			continue
		}
		c.Rx.Add(1)
		switch t {
		case GPDU:
			if c.handler != nil {
				c.handler(teid, append([]byte(nil), payload...), from)
			}
		case EchoRequest:
			seq := uint16(0)
			if n >= 12 {
				seq = binary.BigEndian.Uint16(buf[8:])
			}
			rsp := []byte{0x32, EchoResponse, 0, 6, 0, 0, 0, 0, byte(seq >> 8), byte(seq), 0, 0, 14, 0}
			c.pc.WriteToUDP(rsp, from)
		case ErrorIndication:
			c.log.Warn("GTP-U error indication", "peer", from)
		}
	}
}
