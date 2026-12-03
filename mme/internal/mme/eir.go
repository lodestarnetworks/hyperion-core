package mme

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"lodestarnetworks.co.uk/mme/internal/diameter"
	"lodestarnetworks.co.uk/mme/internal/nas"
)

// S13 is the EIR client used for the equipment identity check.
type S13 interface {
	MEIdentityCheck(ctx context.Context, imei, sv, imsi string, d diameter.Destination) (uint32, error)
}

// SetS13 installs the EIR client.
func (m *MME) SetS13(s S13) { m.s13 = s }

// eirIdentity uses the configured peer's lookup format. On the serving EIR the
// last two IMEISV digits are a software version, not an IMEI check digit.
func eirIdentity(identity string, withCheckDigit bool) (string, string, error) {
	if len(identity) < 14 || strings.Trim(identity, "0123456789") != "" {
		return "", "", errors.New("malformed equipment identity")
	}
	base, sv := identity[:14], ""
	if len(identity) >= 16 {
		sv = identity[14:16]
	}
	if !withCheckDigit {
		return base, sv, nil
	}
	if len(identity) != 15 && len(identity) != 16 {
		return "", "", errors.New("expected IMEI or IMEISV for the EIR")
	}
	sum := 0
	for i, digit := range base {
		n := int(digit - '0')
		if i%2 == 1 {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
	}
	imei := base + string(byte('0'+(10-sum%10)%10))
	if len(identity) == 15 && imei != identity {
		return "", "", errors.New("invalid IMEI check digit")
	}
	return imei, sv, nil
}

func (u *UE) eirUnavailable(err error) error {
	u.m.log.Warn("equipment identity check failed", "imsi", u.IMSI, "err", err)
	if strings.EqualFold(u.m.cfg.EIR.OnError, "reject") {
		return failf(nas.EMMNetworkFailure, "EIR unavailable: %v", err)
	}
	return nil
}

// checkEquipment applies the status policy after an actual ECR/ECA exchange.
func (u *UE) checkEquipment() error {
	m := u.m
	cfg := m.cfg.EIR
	if !cfg.Enabled {
		return nil
	}
	if m.s13 == nil {
		return u.eirUnavailable(errors.New("no S13 client"))
	}
	if len(u.IMEISV) < 14 {
		sv, err := u.identify(nas.IDIMEISV)
		if err != nil {
			if errors.Is(err, errAbort) || errors.Is(err, errNoS1) {
				return err
			}
			return u.eirUnavailable(err)
		}
		u.IMEISV = sv
	}
	imei, sv, err := eirIdentity(u.IMEISV, cfg.IncludeIMEICheckDigit)
	if err != nil {
		return u.eirUnavailable(err)
	}
	dest := diameter.Destination{Realm: cfg.Realm, Host: cfg.Host}
	if dest.Realm == "" {
		dest.Realm = u.hssDestination().Realm
	}
	timeout := cfg.TimeoutMs
	if timeout == 0 {
		timeout = m.cfg.Diameter.RequestTimeoutMs
	}
	ctx, cancel := u.diameterContext(timeout)
	defer cancel()
	st, err := m.s13.MEIdentityCheck(ctx, imei, sv, u.IMSI, dest)
	if err != nil {
		return u.eirUnavailable(err)
	}
	var reject bool
	switch st {
	case diameter.EquipmentWhitelisted:
		reject = strings.EqualFold(cfg.WhitelistPolicy, "reject")
	case diameter.EquipmentBlacklisted:
		reject = !strings.EqualFold(cfg.BlacklistPolicy, "allow")
	case diameter.EquipmentGreylisted:
		reject = strings.EqualFold(cfg.GreylistPolicy, "reject") || (cfg.GreylistPolicy == "" && cfg.RejectGreylisted)
	default:
		return u.eirUnavailable(fmt.Errorf("unknown equipment status %d", st))
	}
	u.equipment = diameter.EquipmentStatusName(st)
	m.event(u.IMSI, "eir", u.equipment, "equipment identity checked")
	if reject {
		return failf(nas.EMMIllegalME, "equipment is %s", u.equipment)
	}
	return nil
}
