package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"

	"lodestarnetworks.co.uk/mme/internal/ident"
)

// Detection describes how the host address was chosen.
type Detection struct {
	IP        net.IP `json:"ip"`
	Interface string `json:"interface"`
	Method    string `json:"method"`
}

// InterfaceInfo is one host interface for the UI.
type InterfaceInfo struct {
	Name  string   `json:"name"`
	Up    bool     `json:"up"`
	Addrs []string `json:"addrs"`
}

func ifaceOf(ip net.IP) string {
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
				return i.Name
			}
		}
	}
	return ""
}

func firstIPv4(name string) (net.IP, error) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	addrs, err := i.Addrs()
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if v4 := n.IP.To4(); v4 != nil && v4.IsGlobalUnicast() {
				return v4, nil
			}
		}
	}
	return nil, fmt.Errorf("interface %s has no usable IPv4 address", name)
}

// DetectHostIP finds the address the MME should use: an explicit interface,
// the POD_IP of a Kubernetes pod, the kernel's preferred source address for
// the default route, or the first global unicast address.
func DetectHostIP(iface string) (Detection, error) {
	if iface != "" {
		ip, err := firstIPv4(iface)
		if err != nil {
			return Detection{}, err
		}
		return Detection{IP: ip, Interface: iface, Method: "interface"}, nil
	}
	if v := net.ParseIP(os.Getenv("POD_IP")); v != nil {
		return Detection{IP: v, Interface: ifaceOf(v), Method: "POD_IP"}, nil
	}
	// A UDP "connect" sends no packets; it asks the kernel which source
	// address the default route would use (honouring "src" hints).
	if c, err := net.Dial("udp4", "192.0.2.1:9"); err == nil {
		ip := c.LocalAddr().(*net.UDPAddr).IP
		c.Close()
		if ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
			return Detection{IP: ip.To4(), Interface: ifaceOf(ip), Method: "default-route"}, nil
		}
	}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		if ip, err := firstIPv4(i.Name); err == nil {
			return Detection{IP: ip, Interface: i.Name, Method: "first-interface"}, nil
		}
	}
	return Detection{IP: net.IPv4(127, 0, 0, 1).To4(), Interface: "lo", Method: "loopback-fallback"},
		errors.New("no global IPv4 address found; falling back to 127.0.0.1")
}

// Interfaces lists host interfaces and addresses.
func Interfaces() []InterfaceInfo {
	ifs, _ := net.Interfaces()
	var out []InterfaceInfo
	for _, i := range ifs {
		info := InterfaceInfo{Name: i.Name, Up: i.Flags&net.FlagUp != 0}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			info.Addrs = append(info.Addrs, a.String())
		}
		out = append(out, info)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Name < out[b].Name })
	return out
}

// Resolved holds the effective runtime values derived from the config.
type Resolved struct {
	Detection Detection `json:"detection"`
	S1IPs     []net.IP  `json:"s1_ips"`
	S11IP     net.IP    `json:"s11_ip"`
	// DiameterSource is the bound source of Diameter connections (nil: kernel choice).
	DiameterSource net.IP `json:"diameter_source,omitempty"`
	// Detected reports whether any address came from host detection.
	Detected    bool         `json:"detected"`
	OriginHost  string       `json:"origin_host"`
	OriginRealm string       `json:"origin_realm"`
	PLMNs       []ident.PLMN `json:"plmns"`
	Warning     string       `json:"warning,omitempty"`
}

// Resolve computes effective addresses and identities.
func (c *Config) Resolve() (*Resolved, error) {
	r := &Resolved{}
	det, err := DetectHostIP(c.Network.Interface)
	if err != nil {
		r.Warning = err.Error()
	}
	r.Detection = det
	for _, a := range c.Network.S1Addresses {
		if a == Auto || a == "" {
			r.Detected = true
			r.S1IPs = append(r.S1IPs, det.IP)
		} else if ip := net.ParseIP(a); ip != nil {
			r.S1IPs = append(r.S1IPs, ip)
		}
	}
	if len(r.S1IPs) == 0 {
		r.Detected = true
		r.S1IPs = []net.IP{det.IP}
	}
	if c.Network.S11Address == Auto || c.Network.S11Address == "" {
		r.Detected = true
		r.S11IP = det.IP
	} else {
		r.S11IP = net.ParseIP(c.Network.S11Address)
	}
	switch s := c.Diameter.SourceAddress; {
	case strings.EqualFold(s, "s11"):
		r.DiameterSource = r.S11IP
	case s != "":
		r.DiameterSource = net.ParseIP(s)
	}
	for i := range c.Operators {
		r.PLMNs = append(r.PLMNs, c.Operators[i].PLMN())
	}
	if len(r.PLMNs) == 0 {
		return r, errors.New("no operators configured")
	}
	r.OriginRealm = c.Diameter.OriginRealm
	if r.OriginRealm == "" || r.OriginRealm == Auto {
		r.OriginRealm = r.PLMNs[0].Realm()
	}
	r.OriginHost = c.Diameter.OriginHost
	if r.OriginHost == "" || r.OriginHost == Auto {
		name := strings.ToLower(strings.ReplaceAll(c.MME.Name, " ", "-"))
		r.OriginHost = name + "." + r.OriginRealm
	}
	return r, nil
}
