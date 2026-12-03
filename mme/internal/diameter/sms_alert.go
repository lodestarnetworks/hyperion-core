package diameter

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"lodestarnetworks.co.uk/mme/internal/ident"
)

// CmdALR is the Alert-Service-Centre command. Some paired SMSCs accept it on SGd.
const CmdALR uint32 = 8388648

func (s *SGd) request(command uint32) *Message {
	m := NewRequest(command, AppSGd, true)
	m.Add(Str(AVPSessionID, 0, fmt.Sprintf("%s;%d;%d;sgd", s.ID.OriginHost, s.boot, s.sess.Add(1))),
		Group(AVPVendorSpecificAppID, 0, U32(AVPVendorID, 0, Vendor3GPP), U32(AVPAuthApplicationID, 0, AppSGd)),
		U32(AVPAuthSessionState, 0, 1))
	m.Add(s.ID.Origin()...)
	if s.Host != "" {
		m.Add(Str(AVPDestinationHost, 0, s.Host))
	}
	realm := s.Realm
	if realm == "" {
		realm = s.ID.OriginRealm
	}
	m.Add(Str(AVPDestinationRealm, 0, realm))
	return m
}

// smscMSISDN is the external SMSC's length-prefixed international E.164 address.
func smscMSISDN(msisdn string) ([]byte, error) {
	digits := strings.TrimPrefix(msisdn, "+")
	if len(digits) == 0 || len(digits) > 15 || strings.Trim(digits, "0123456789") != "" {
		return nil, errors.New("invalid SGd MSISDN")
	}
	b := ident.EncodeTBCD(digits)
	return append([]byte{byte(len(b) + 1), 0x91}, b...), nil
}

func (s *SGd) AlertServiceCentre(ctx context.Context, imsi, msisdn string, sc []byte) error {
	if imsi == "" || len(sc) == 0 {
		return errors.New("SGd ALR requires subscriber and service centre")
	}
	m := s.request(CmdALR)
	m.Add(Str(AVPUserName, 0, imsi), Octets(AVPSCAddress, Vendor3GPP, sc))
	if msisdn != "" {
		b, err := smscMSISDN(msisdn)
		if err != nil {
			return err
		}
		m.Add(Octets(AVPMSISDN, Vendor3GPP, b))
	}
	a, err := s.Router.Send(ctx, m)
	if err != nil {
		return err
	}
	if a.IsRequest() || a.Code != CmdALR || a.App != AppSGd || a.E2E != m.E2E ||
		a.Find(AVPSessionID, 0).String() != m.Find(AVPSessionID, 0).String() {
		return errors.New("invalid ALA transaction")
	}
	rc := a.Find(AVPResultCode, 0)
	if rc == nil || len(rc.Data) != 4 {
		return errors.New("missing or invalid ALA Result-Code")
	}
	if v := rc.Uint32(); v < 2000 || v >= 3000 {
		return &ResultError{Code: v}
	}
	return nil
}
