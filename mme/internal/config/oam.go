package config

import (
	"fmt"
	"net/netip"
)

// ValidateOAMListener accepts only a numeric loopback endpoint. Resolving
// names or accepting unspecified interfaces would expose plain HTTP OAM.
func ValidateOAMListener(s string) error {
	addr, err := netip.ParseAddrPort(s)
	if err != nil || !addr.Addr().Unmap().IsLoopback() || addr.Port() == 0 || addr.Addr().Zone() != "" {
		return fmt.Errorf("must be a numeric loopback IP and a nonzero TCP port")
	}
	return nil
}
