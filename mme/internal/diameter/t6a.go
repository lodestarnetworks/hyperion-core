package diameter

// T6a (3GPP TS 29.128): non-IP data delivery between the MME and a Service
// Capability Exposure Function. A PDN connection whose subscription selects
// SCEF-based delivery has no SGW or PGW: the MME opens a T6a connection
// (Connection-Management), relays uplink data the UE sends in NAS
// (MO-Data) and delivers what the SCEF sends (MT-Data).

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/mme/internal/ident"
)

// AppT6a is the T6a/T6b application.
const AppT6a uint32 = 16777346

// T6a command codes.
const (
	CmdCMR uint32 = 8388732 // Connection-Management
	CmdODR uint32 = 8388733 // MO-Data
	CmdTDR uint32 = 8388734 // MT-Data
)

// T6a AVP codes (3GPP vendor except Service-Selection).
const (
	AVPBearerIdentifier         uint32 = 1020
	AVPConnectionAction         uint32 = 4314
	AVPNonIPData                uint32 = 4315
	AVPSCEFID                   uint32 = 3125
	AVPSCEFRealm                uint32 = 1684
	AVPNonIPDataDeliveryMech    uint32 = 1682
	AVPNonIPPDNTypeIndicator    uint32 = 1681
	AVPServingPLMNRateControl   uint32 = 4310
	AVPUplinkRateLimit          uint32 = 4311
	AVPDownlinkRateLimit        uint32 = 4312
	AVPCMRFlags                 uint32 = 4317
	AVPTDAFlags                 uint32 = 4321
	AVPSCEFReferenceID          uint32 = 3124
	ErrorUserTemporarilyUnreach uint32 = 5653 // DIAMETER_ERROR_USER_TEMPORARILY_UNREACHABLE
	ErrorInvalidEPSBearer       uint32 = 5651
	ErrorNIDDConfigNotAvailable uint32 = 5652
	ConnectionEstablishment     uint32 = 0
	ConnectionRelease           uint32 = 1
	ConnectionUpdate            uint32 = 2
	NonIPDeliverySGi            uint32 = 0
	NonIPDeliverySCEF           uint32 = 1
	PDNTypeNonIP                uint32 = 4
)

// T6a is the MME side of T6a.
type T6a struct {
	Router *Router
	ID     *Identity
	sess   atomic.Uint64
	boot   uint32
}

// NewT6a creates a T6a client.
func NewT6a(r *Router, id *Identity) *T6a {
	return &T6a{Router: r, ID: id, boot: uint32(time.Now().Unix())}
}

// SCEFDest names the SCEF of a PDN connection.
type SCEFDest struct {
	Host  string `json:"host"`
	Realm string `json:"realm"`
}

func (t *T6a) base(cmd uint32, imsi, msisdn string, ebi uint8, d SCEFDest) *Message {
	m := NewRequest(cmd, AppT6a, true)
	m.Add(Str(AVPSessionID, 0, fmt.Sprintf("%s;%d;%d;t6a", t.ID.OriginHost, t.boot, t.sess.Add(1))),
		Group(AVPVendorSpecificAppID, 0, U32(AVPVendorID, 0, Vendor3GPP), U32(AVPAuthApplicationID, 0, AppT6a)),
		U32(AVPAuthSessionState, 0, 1))
	m.Add(t.ID.Origin()...)
	if d.Host != "" {
		m.Add(Str(AVPDestinationHost, 0, d.Host))
	}
	realm := d.Realm
	if realm == "" {
		realm = t.ID.OriginRealm
	}
	uid := []*AVP{Str(AVPUserName, 0, imsi)}
	if msisdn != "" {
		uid = append(uid, Octets(AVPMSISDN, Vendor3GPP, ident.EncodeTBCD(msisdn)))
	}
	return m.Add(Str(AVPDestinationRealm, 0, realm), Group(AVPUserIdentifier, Vendor3GPP, uid...),
		Octets(AVPBearerIdentifier, Vendor3GPP, []byte{ebi}))
}

// Connect opens (or with release, closes) the T6a connection for a PDN
// connection (Connection-Management-Request).
func (t *T6a) Connect(ctx context.Context, imsi, msisdn string, ebi uint8, apn string, d SCEFDest, release bool) error {
	action := ConnectionEstablishment
	if release {
		action = ConnectionRelease
	}
	m := t.base(CmdCMR, imsi, msisdn, ebi, d).Add(U32(AVPConnectionAction, Vendor3GPP, action))
	if !release {
		m.Add(Str(AVPServiceSelection, 0, apn), U32(AVPRATType, Vendor3GPP, RATTypeEUTRAN))
	}
	a, err := t.Router.Send(ctx, m)
	if err != nil {
		return err
	}
	return a.Result()
}

// MOData relays uplink non-IP data (MO-Data-Request).
func (t *T6a) MOData(ctx context.Context, imsi, msisdn string, ebi uint8, d SCEFDest, data []byte) error {
	a, err := t.Router.Send(ctx, t.base(CmdODR, imsi, msisdn, ebi, d).Add(Octets(AVPNonIPData, Vendor3GPP, data)))
	if err != nil {
		return err
	}
	return a.Result()
}

// MTData is a parsed MT-Data-Request.
type MTData struct {
	IMSI string
	EBI  uint8
	Data []byte
}

// ParseTDR decodes an MT-Data-Request.
func ParseTDR(m *Message) (*MTData, error) {
	r := &MTData{}
	if uid := m.Find(AVPUserIdentifier, Vendor3GPP); uid != nil {
		r.IMSI = Find(uid.Children(), AVPUserName, 0).String()
	}
	if r.IMSI == "" {
		r.IMSI = m.Find(AVPUserName, 0).String()
	}
	b, d := m.Find(AVPBearerIdentifier, Vendor3GPP), m.Find(AVPNonIPData, Vendor3GPP)
	if r.IMSI == "" || b == nil || len(b.Data) == 0 || d == nil {
		return nil, ErrMissingAVP
	}
	r.EBI, r.Data = b.Data[len(b.Data)-1], d.Data
	return r, nil
}

// MTDataRequest builds an MT-Data-Request (SCEF simulators and tests).
func MTDataRequest(id *Identity, session, destHost, destRealm, imsi string, ebi uint8, data []byte) *Message {
	m := NewRequest(CmdTDR, AppT6a, true)
	m.Add(Str(AVPSessionID, 0, session),
		Group(AVPVendorSpecificAppID, 0, U32(AVPVendorID, 0, Vendor3GPP), U32(AVPAuthApplicationID, 0, AppT6a)),
		U32(AVPAuthSessionState, 0, 1))
	m.Add(id.Origin()...)
	return m.Add(Str(AVPDestinationHost, 0, destHost), Str(AVPDestinationRealm, 0, destRealm),
		Group(AVPUserIdentifier, Vendor3GPP, Str(AVPUserName, 0, imsi)),
		Octets(AVPBearerIdentifier, Vendor3GPP, []byte{ebi}), Octets(AVPNonIPData, Vendor3GPP, data))
}

// AnswerTDR builds the MT-Data answer; retry is the time the UE is
// expected to be reachable when it is temporarily unreachable.
func AnswerTDR(id *Identity, req *Message, result uint32, experimental bool, retry time.Time) *Message {
	a := AnswerFor(id, req, AppT6a, result, experimental)
	if !retry.IsZero() {
		a.Add(Time(AVPRequestedRetransmissionTime, Vendor3GPP, retry))
	}
	return a
}
