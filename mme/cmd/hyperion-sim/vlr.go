package main

import (
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/nas"
	"lodestarnetworks.co.uk/mme/internal/sctp"
	"lodestarnetworks.co.uk/mme/internal/sgsap"
)

// vlrStub is a minimal MSC/VLR serving SGs: location updates with TMSI
// allocation, detach indications, paging for CS calls and SMS, and SMS
// relay (uplink unitdata answered with downlink unitdata).
type vlrStub struct {
	ln   *sctp.Listener
	log  *slog.Logger
	lai  sgsap.LAI
	name string

	mu    sync.Mutex
	conn  *sctp.Conn
	tmsi  atomic.Uint32
	got   chan *sgsap.Message
	stats map[uint8]int
}

func newVLR(addr string, plmn ident.PLMN, log *slog.Logger) (*vlrStub, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ln, err := sctp.Listen([]net.IP{net.ParseIP(host)}, sgsap.Port, sctp.Config{OutStreams: 4, InStreams: 4})
	if err != nil {
		return nil, err
	}
	v := &vlrStub{ln: ln, log: log, lai: sgsap.LAI{PLMN: plmn, LAC: 0x0101}, name: "vlr1.lab.hyperion",
		got: make(chan *sgsap.Message, 64), stats: map[uint8]int{}}
	v.tmsi.Store(0x7000_0000)
	go v.accept()
	return v, nil
}

func (v *vlrStub) accept() {
	for {
		c, err := v.ln.Accept()
		if err != nil {
			return
		}
		v.mu.Lock()
		v.conn = c
		v.mu.Unlock()
		go v.read(c)
	}
}

func (v *vlrStub) up() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.conn != nil
}

func (v *vlrStub) send(m *sgsap.Message) error {
	v.mu.Lock()
	c := v.conn
	v.mu.Unlock()
	if c == nil {
		return fmt.Errorf("no SGs association from the MME")
	}
	_, err := c.WriteMsg(m.Marshal(), 1, sgsap.PPID)
	return err
}

func (v *vlrStub) read(c *sctp.Conn) {
	buf := make([]byte, 4096)
	for {
		n, _, err := c.ReadMsg(buf)
		if err != nil {
			return
		}
		m, err := sgsap.Parse(append([]byte(nil), buf[:n]...))
		if err != nil {
			continue
		}
		v.mu.Lock()
		v.stats[m.Type]++
		v.mu.Unlock()
		imsi := sgsap.EncodeIMSI(m.IMSI())
		switch m.Type {
		case sgsap.LocationUpdateRequest:
			v.send(sgsap.New(sgsap.LocationUpdateAccept).Add(sgsap.IEIMSI, imsi).Add(sgsap.IELAI, v.lai.Bytes()).
				Add(sgsap.IEMobileIdentity, nas.EncodeMobileIDTMSI(v.tmsi.Add(1))))
		case sgsap.EPSDetachIndication:
			v.send(sgsap.New(sgsap.EPSDetachAck).Add(sgsap.IEIMSI, imsi))
		case sgsap.IMSIDetachIndication:
			v.send(sgsap.New(sgsap.IMSIDetachAck).Add(sgsap.IEIMSI, imsi))
		case sgsap.UplinkUnitdata:
			// CP-ACK for the MO CP-DATA (TS 24.011 7.2.2).
			v.send(sgsap.New(sgsap.DownlinkUnitdata).Add(sgsap.IEIMSI, imsi).Add(sgsap.IENASContainer, []byte{0x89, 0x04}))
		case sgsap.ServiceRequest:
			if s, _ := m.U8(sgsap.IEServiceIndicator); s == sgsap.ServiceSMS {
				// MT SMS: CP-DATA carrying an RP-ACK stands in for the delivery.
				v.send(sgsap.New(sgsap.DownlinkUnitdata).Add(sgsap.IEIMSI, imsi).
					Add(sgsap.IENASContainer, []byte{0x09, 0x01, 0x02, 0x03, 0x2a}))
			}
		}
		select {
		case v.got <- m:
		default:
		}
	}
}

// await returns the next SGsAP message of a type the VLR received.
func (v *vlrStub) await(t uint8, d time.Duration) (*sgsap.Message, error) {
	deadline := time.After(d)
	for {
		select {
		case m := <-v.got:
			if m.Type == t {
				return m, nil
			}
		case <-deadline:
			return nil, fmt.Errorf("VLR did not receive %s", sgsap.Name(t))
		}
	}
}

// page asks the MME to page a UE for a CS call or an SMS.
func (v *vlrStub) page(imsi string, svc uint8) error {
	m := sgsap.New(sgsap.PagingRequest).Add(sgsap.IEIMSI, sgsap.EncodeIMSI(imsi)).
		Add(sgsap.IEVLRName, sgsap.EncodeName(v.name)).Add(sgsap.IEServiceIndicator, []byte{svc})
	if svc == sgsap.ServiceCS {
		m.Add(sgsap.IECLI, []byte{0x91, 0x44, 0x77, 0x00, 0x90, 0x00, 0xf1})
	}
	return v.send(m.Add(sgsap.IELAI, v.lai.Bytes()))
}
