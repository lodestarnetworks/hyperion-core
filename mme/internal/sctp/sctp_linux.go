//go:build linux

// Package sctp provides one-to-one style SCTP associations on the Linux
// kernel SCTP stack, integrated with the Go runtime poller. It supports
// multi-homed binding, stream ids and payload protocol identifiers as
// required for S1AP (PPID 18, TS 36.412) and Diameter/SGsAP over SCTP.
package sctp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	ipprotoSCTP         = 132
	solSCTP             = 132
	sctpRTOInfo         = 0
	sctpInitMsg         = 2
	sctpNoDelay         = 3
	sctpEvents          = 11
	sctpStatus          = 14
	sctpSockoptBindxAdd = 100
	cmsgSndRcv          = 1
	msgNotification     = 0x8000

	notifAssocChange = 0x8001
	notifShutdown    = 0x8005

	stateCommUp       = 0
	stateCommLost     = 1
	stateRestart      = 2
	stateShutdownComp = 3
	stateCantStart    = 4
)

// PPIDs used by the MME.
const (
	PPIDS1AP     uint32 = 18
	PPIDDiameter uint32 = 46
	PPIDSGsAP    uint32 = 0
)

// Config tunes associations.
type Config struct {
	OutStreams   uint16
	InStreams    uint16
	MaxAttempts  uint16
	RTOInitialMs uint32
	RTOMinMs     uint32
	RTOMaxMs     uint32
}

func (c *Config) defaults() {
	if c.OutStreams == 0 {
		c.OutStreams = 16
	}
	if c.InStreams == 0 {
		c.InStreams = 16
	}
	if c.MaxAttempts == 0 {
		c.MaxAttempts = 4
	}
}

func setsockopt(fd, level, opt int, p unsafe.Pointer, l uintptr) error {
	_, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), uintptr(level), uintptr(opt), uintptr(p), l, 0)
	if e != 0 {
		return e
	}
	return nil
}

func getsockopt(fd, level, opt int, p unsafe.Pointer, l *uint32) error {
	_, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), uintptr(level), uintptr(opt), uintptr(p), uintptr(unsafe.Pointer(l)), 0)
	if e != 0 {
		return e
	}
	return nil
}

func configure(fd int, c Config) error {
	init := [4]uint16{c.OutStreams, c.InStreams, c.MaxAttempts, 0}
	if err := setsockopt(fd, solSCTP, sctpInitMsg, unsafe.Pointer(&init[0]), 8); err != nil {
		return fmt.Errorf("SCTP_INITMSG: %w", err)
	}
	// data_io, association, address, send_failure, peer_error, shutdown
	ev := [6]byte{1, 1, 0, 0, 0, 1}
	if err := setsockopt(fd, solSCTP, sctpEvents, unsafe.Pointer(&ev[0]), uintptr(len(ev))); err != nil {
		return fmt.Errorf("SCTP_EVENTS: %w", err)
	}
	one := int32(1)
	if err := setsockopt(fd, solSCTP, sctpNoDelay, unsafe.Pointer(&one), 4); err != nil {
		return fmt.Errorf("SCTP_NODELAY: %w", err)
	}
	if c.RTOInitialMs != 0 || c.RTOMinMs != 0 || c.RTOMaxMs != 0 {
		rto := [4]uint32{0, c.RTOInitialMs, c.RTOMaxMs, c.RTOMinMs}
		if err := setsockopt(fd, solSCTP, sctpRTOInfo, unsafe.Pointer(&rto[0]), 16); err != nil {
			return fmt.Errorf("SCTP_RTOINFO: %w", err)
		}
	}
	return nil
}

func family(ips []net.IP) int {
	for _, ip := range ips {
		if ip.To4() == nil && ip.To16() != nil {
			return syscall.AF_INET6
		}
	}
	return syscall.AF_INET
}

func sockaddr(fam int, ip net.IP, port int) syscall.Sockaddr {
	if fam == syscall.AF_INET6 {
		sa := &syscall.SockaddrInet6{Port: port}
		if ip != nil {
			copy(sa.Addr[:], ip.To16())
		}
		return sa
	}
	sa := &syscall.SockaddrInet4{Port: port}
	if ip != nil {
		copy(sa.Addr[:], ip.To4())
	}
	return sa
}

func rawSockaddr(fam int, ip net.IP, port int) []byte {
	if fam == syscall.AF_INET6 {
		b := make([]byte, 28)
		binary.NativeEndian.PutUint16(b[0:2], syscall.AF_INET6)
		binary.BigEndian.PutUint16(b[2:4], uint16(port))
		copy(b[8:24], ip.To16())
		return b
	}
	b := make([]byte, 16)
	binary.NativeEndian.PutUint16(b[0:2], syscall.AF_INET)
	binary.BigEndian.PutUint16(b[2:4], uint16(port))
	copy(b[4:8], ip.To4())
	return b
}

func bindAll(fd, fam int, ips []net.IP, port int) error {
	if len(ips) == 0 {
		return syscall.Bind(fd, sockaddr(fam, nil, port))
	}
	if err := syscall.Bind(fd, sockaddr(fam, ips[0], port)); err != nil {
		return fmt.Errorf("bind %s:%d: %w", ips[0], port, err)
	}
	if len(ips) > 1 {
		var packed []byte
		for _, ip := range ips[1:] {
			packed = append(packed, rawSockaddr(fam, ip, port)...)
		}
		if err := setsockopt(fd, solSCTP, sctpSockoptBindxAdd, unsafe.Pointer(&packed[0]), uintptr(len(packed))); err != nil {
			return fmt.Errorf("sctp_bindx: %w", err)
		}
	}
	return nil
}

// Addr is an SCTP endpoint address (possibly multi-homed).
type Addr struct {
	IPs  []net.IP
	Port int
}

func (a *Addr) Network() string { return "sctp" }
func (a *Addr) String() string {
	if a == nil || len(a.IPs) == 0 {
		return "?"
	}
	return net.JoinHostPort(a.IPs[0].String(), fmt.Sprint(a.Port))
}

func addrFrom(sa syscall.Sockaddr) *Addr {
	switch v := sa.(type) {
	case *syscall.SockaddrInet4:
		return &Addr{IPs: []net.IP{net.IP(append([]byte(nil), v.Addr[:]...))}, Port: v.Port}
	case *syscall.SockaddrInet6:
		return &Addr{IPs: []net.IP{net.IP(append([]byte(nil), v.Addr[:]...))}, Port: v.Port}
	}
	return &Addr{}
}

// Listener accepts SCTP associations.
type Listener struct {
	file *os.File
	rc   syscall.RawConn
	addr *Addr
}

// Listen binds to ips:port (all addresses when ips is empty) and listens.
func Listen(ips []net.IP, port int, cfg Config) (*Listener, error) {
	cfg.defaults()
	fam := family(ips)
	fd, err := syscall.Socket(fam, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, ipprotoSCTP)
	if err != nil {
		if errors.Is(err, syscall.EPROTONOSUPPORT) || errors.Is(err, syscall.ESOCKTNOSUPPORT) {
			return nil, fmt.Errorf("kernel SCTP not available (load it with 'modprobe sctp'): %w", err)
		}
		return nil, err
	}
	fail := func(e error) (*Listener, error) { syscall.Close(fd); return nil, e }
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		return fail(err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 8<<20)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 8<<20)
	if err := configure(fd, cfg); err != nil {
		return fail(err)
	}
	if err := bindAll(fd, fam, ips, port); err != nil {
		return fail(err)
	}
	if err := syscall.Listen(fd, 1024); err != nil {
		return fail(err)
	}
	if sa, err := syscall.Getsockname(fd); err == nil && port == 0 {
		port = addrFrom(sa).Port
	}
	f := os.NewFile(uintptr(fd), "sctp-listener")
	rc, err := f.SyscallConn()
	if err != nil {
		f.Close()
		return nil, err
	}
	return &Listener{file: f, rc: rc, addr: &Addr{IPs: ips, Port: port}}, nil
}

// Addr returns the bound address.
func (l *Listener) Addr() net.Addr { return l.addr }

// Close stops the listener.
func (l *Listener) Close() error { return l.file.Close() }

// Accept waits for the next association.
func (l *Listener) Accept() (*Conn, error) {
	var nfd int
	var sa syscall.Sockaddr
	var aerr error
	err := l.rc.Read(func(fd uintptr) bool {
		nfd, sa, aerr = syscall.Accept4(int(fd), syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC)
		return aerr != syscall.EAGAIN
	})
	if err != nil {
		return nil, err
	}
	if aerr != nil {
		return nil, aerr
	}
	return newConn(nfd, addrFrom(sa))
}

// Conn is one SCTP association.
type Conn struct {
	file   *os.File
	rc     syscall.RawConn
	remote *Addr
	local  *Addr
	oob    []byte
	wmu    sync.Mutex
	in     uint16
	out    uint16
}

func newConn(fd int, remote *Addr) (*Conn, error) {
	f := os.NewFile(uintptr(fd), "sctp")
	rc, err := f.SyscallConn()
	if err != nil {
		f.Close()
		return nil, err
	}
	c := &Conn{file: f, rc: rc, remote: remote, oob: make([]byte, 256)}
	if sa, err := syscall.Getsockname(fd); err == nil {
		c.local = addrFrom(sa)
	}
	c.refreshStreams()
	return c, nil
}

func (c *Conn) refreshStreams() {
	_ = c.rc.Control(func(fd uintptr) {
		var buf [512]byte
		l := uint32(len(buf))
		if getsockopt(int(fd), solSCTP, sctpStatus, unsafe.Pointer(&buf[0]), &l) == nil {
			c.in = binary.NativeEndian.Uint16(buf[16:18])
			c.out = binary.NativeEndian.Uint16(buf[18:20])
		}
	})
}

// Dial connects to remote:port, optionally binding local addresses.
func Dial(local []net.IP, remote net.IP, port int, cfg Config, timeout time.Duration) (*Conn, error) {
	cfg.defaults()
	fam := family(append(append([]net.IP{}, local...), remote))
	fd, err := syscall.Socket(fam, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, ipprotoSCTP)
	if err != nil {
		return nil, err
	}
	if err := configure(fd, cfg); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	if len(local) > 0 {
		if err := bindAll(fd, fam, local, 0); err != nil {
			syscall.Close(fd)
			return nil, err
		}
	}
	f := os.NewFile(uintptr(fd), "sctp")
	rc, err := f.SyscallConn()
	if err != nil {
		f.Close()
		return nil, err
	}
	if timeout > 0 {
		_ = f.SetWriteDeadline(time.Now().Add(timeout))
	}
	first := true
	var cerr error
	werr := rc.Write(func(fd uintptr) bool {
		if first {
			first = false
			cerr = syscall.Connect(int(fd), sockaddr(fam, remote, port))
			if cerr == syscall.EINPROGRESS {
				cerr = nil
				return false
			}
			return true
		}
		v, e := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_ERROR)
		if e != nil {
			cerr = e
		} else if v != 0 {
			cerr = syscall.Errno(v)
		}
		return true
	})
	_ = f.SetWriteDeadline(time.Time{})
	if werr == nil {
		werr = cerr
	}
	if werr != nil {
		f.Close()
		return nil, fmt.Errorf("sctp connect %s:%d: %w", remote, port, werr)
	}
	c := &Conn{file: f, rc: rc, remote: &Addr{IPs: []net.IP{remote}, Port: port}, oob: make([]byte, 256)}
	if sa, err := syscall.Getsockname(fd); err == nil {
		c.local = addrFrom(sa)
	}
	c.refreshStreams()
	return c, nil
}

// RemoteAddr returns the peer's primary address.
func (c *Conn) RemoteAddr() net.Addr { return c.remote }

// LocalAddr returns the local address.
func (c *Conn) LocalAddr() net.Addr { return c.local }

// Streams returns the negotiated inbound and outbound stream counts.
func (c *Conn) Streams() (in, out uint16) { return c.in, c.out }

// Close shuts the association down gracefully.
func (c *Conn) Close() error { return c.file.Close() }

// SetReadDeadline sets the read deadline.
func (c *Conn) SetReadDeadline(t time.Time) error { return c.file.SetReadDeadline(t) }

// Info describes a received message.
type Info struct {
	Stream uint16
	PPID   uint32
}

// ReadMsg reads one user message. Notifications are consumed internally;
// association loss or shutdown is reported as io.EOF.
func (c *Conn) ReadMsg(b []byte) (int, Info, error) {
	for {
		var n, oobn, flags int
		var rerr error
		err := c.rc.Read(func(fd uintptr) bool {
			n, oobn, flags, _, rerr = syscall.Recvmsg(int(fd), b, c.oob, 0)
			return rerr != syscall.EAGAIN
		})
		if err != nil {
			return 0, Info{}, err
		}
		if rerr != nil {
			if rerr == syscall.ECONNRESET || rerr == syscall.ENOTCONN {
				return 0, Info{}, io.EOF
			}
			return 0, Info{}, rerr
		}
		if flags&msgNotification != 0 {
			if n >= 8 {
				typ := binary.NativeEndian.Uint16(b[0:2])
				switch typ {
				case notifShutdown:
					return 0, Info{}, io.EOF
				case notifAssocChange:
					if n >= 12 {
						switch binary.NativeEndian.Uint16(b[8:10]) {
						case stateCommLost, stateShutdownComp, stateCantStart:
							return 0, Info{}, io.EOF
						case stateCommUp, stateRestart:
							if n >= 16 {
								c.out = binary.NativeEndian.Uint16(b[12:14])
								c.in = binary.NativeEndian.Uint16(b[14:16])
							}
						}
					}
				}
			}
			continue
		}
		if n == 0 {
			return 0, Info{}, io.EOF
		}
		var info Info
		if msgs, err := syscall.ParseSocketControlMessage(c.oob[:oobn]); err == nil {
			for _, m := range msgs {
				if m.Header.Level == solSCTP && m.Header.Type == cmsgSndRcv && len(m.Data) >= 12 {
					info.Stream = binary.NativeEndian.Uint16(m.Data[0:2])
					info.PPID = binary.BigEndian.Uint32(m.Data[8:12])
				}
			}
		}
		return n, info, nil
	}
}

// WriteMsg sends one user message on the given stream with the given PPID.
func (c *Conn) WriteMsg(b []byte, stream uint16, ppid uint32) (int, error) {
	cmsg := make([]byte, syscall.CmsgSpace(32))
	h := (*syscall.Cmsghdr)(unsafe.Pointer(&cmsg[0]))
	h.Level = solSCTP
	h.Type = cmsgSndRcv
	h.SetLen(syscall.CmsgLen(32))
	data := cmsg[syscall.CmsgLen(0):]
	binary.NativeEndian.PutUint16(data[0:2], stream)
	binary.BigEndian.PutUint32(data[8:12], ppid)
	c.wmu.Lock()
	defer c.wmu.Unlock()
	var n int
	var werr error
	err := c.rc.Write(func(fd uintptr) bool {
		n, werr = syscall.SendmsgN(int(fd), b, cmsg, nil, 0)
		return werr != syscall.EAGAIN
	})
	if err != nil {
		return 0, err
	}
	return n, werr
}

// Available reports whether kernel SCTP sockets can be created.
func Available() error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, ipprotoSCTP)
	if err != nil {
		return err
	}
	syscall.Close(fd)
	return nil
}
