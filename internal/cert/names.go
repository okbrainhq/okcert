package cert

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

var (
	// Standard DNS hostname label (RFC 1123).
	dnsLabelPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	// Safe base filename characters.
	unsafeFilenameChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
)

// SANs holds normalized DNS names and IP addresses for a server certificate.
type SANs struct {
	DNSNames    []string
	IPAddresses []net.IP
}

// Empty reports whether no DNS names or IP addresses are set.
func (s SANs) Empty() bool {
	return len(s.DNSNames) == 0 && len(s.IPAddresses) == 0
}

// Primary returns the first DNS name if present, otherwise the first IP string.
func (s SANs) Primary() string {
	if len(s.DNSNames) > 0 {
		return s.DNSNames[0]
	}
	if len(s.IPAddresses) > 0 {
		return s.IPAddresses[0].String()
	}
	return ""
}

// DefaultFileBase turns a primary host/IP into a clean filename stem.
func DefaultFileBase(host string) string {
	s := strings.TrimSpace(host)
	s = strings.ReplaceAll(s, "*", "wildcard")
	s = strings.ReplaceAll(s, ":", "_")
	s = unsafeFilenameChars.ReplaceAllString(s, "_")
	s = strings.Trim(s, "._-")
	if s == "" {
		return "server"
	}
	return s
}

// ParseHosts validates and normalizes hostnames (including .local, localhost,
// and wildcards like *.dev.local) and IP addresses (IPv4 or IPv6) into SANs.
func ParseHosts(inputs []string) (SANs, error) {
	var (
		dnsSeen = map[string]bool{}
		ipSeen  = map[netip.Addr]bool{}
		dnsList []string
		ipList  []netip.Addr
	)
	for _, raw := range inputs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "://") {
			return SANs{}, fmt.Errorf("invalid host %q: pass a hostname or IP, not a URL", raw)
		}
		if strings.Contains(s, "/") {
			return SANs{}, fmt.Errorf("invalid host %q: do not include a path or CIDR mask", raw)
		}
		// Try parsing as an IP address first (strip brackets if user passed [::1]).
		ipCandidate := s
		if strings.HasPrefix(ipCandidate, "[") && strings.HasSuffix(ipCandidate, "]") {
			ipCandidate = ipCandidate[1 : len(ipCandidate)-1]
		}
		if addr, err := netip.ParseAddr(ipCandidate); err == nil {
			if addr.Zone() != "" {
				return SANs{}, fmt.Errorf("invalid IP %q: remove the interface zone (e.g. %%en0)", raw)
			}
			addr = addr.Unmap()
			if !ipSeen[addr] {
				ipSeen[addr] = true
				ipList = append(ipList, addr)
			}
			continue
		}
		if strings.Contains(s, ":") {
			return SANs{}, fmt.Errorf("invalid host %q: do not include a port number", raw)
		}
		dns, err := NormalizeDNSName(s)
		if err != nil {
			return SANs{}, err
		}
		if !dnsSeen[dns] {
			dnsSeen[dns] = true
			dnsList = append(dnsList, dns)
		}
	}
	if len(dnsList) == 0 && len(ipList) == 0 {
		return SANs{}, fmt.Errorf("at least one hostname or IP address is required")
	}
	slices.Sort(dnsList)
	slices.SortFunc(ipList, func(a, b netip.Addr) int { return a.Compare(b) })

	ips := make([]net.IP, 0, len(ipList))
	for _, addr := range ipList {
		ips = append(ips, net.IP(addr.AsSlice()))
	}
	return SANs{DNSNames: dnsList, IPAddresses: ips}, nil
}

// NormalizeDNSName validates a DNS name (including localhost, single-label
// hostnames, .local mDNS names, and single-leftmost-label wildcards such as
// *.dev.local).
func NormalizeDNSName(raw string) (string, error) {
	for i := range len(raw) {
		if raw[i] >= 0x80 {
			return "", fmt.Errorf("invalid hostname %q: use ASCII/punycode (xn--...)", raw)
		}
	}
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if d == "" || len(d) > 253 {
		return "", fmt.Errorf("invalid hostname %q", raw)
	}
	labels := strings.Split(d, ".")
	start := 0
	if labels[0] == "*" {
		if len(labels) < 2 {
			return "", fmt.Errorf("invalid wildcard hostname %q", raw)
		}
		start = 1
	}
	for i := start; i < len(labels); i++ {
		if !dnsLabelPattern.MatchString(labels[i]) {
			return "", fmt.Errorf("invalid hostname %q", raw)
		}
	}
	return d, nil
}

// DetectLocalHosts discovers this machine's Bonjour (.local) hostname,
// loopback addresses, and active LAN IPv4 addresses.
func DetectLocalHosts() []string {
	var hosts []string
	if local := detectLocalHostname(); local != "" {
		hosts = append(hosts, local)
	}
	hosts = append(hosts, "localhost", "127.0.0.1", "::1")

	ifaces, err := net.Interfaces()
	if err != nil {
		return hosts
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if !addr.Is4() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
				continue
			}
			hosts = append(hosts, addr.String())
		}
	}
	return hosts
}

// LocalHostname returns this machine's normalized Bonjour (.local) hostname,
// or an empty string if it cannot be determined.
func LocalHostname() string {
	return detectLocalHostname()
}

func detectLocalHostname() string {
	if runtime.GOOS == "darwin" {
		if out, err := exec.Command("scutil", "--get", "LocalHostName").Output(); err == nil {
			name := strings.TrimSpace(string(out))
			if name != "" {
				if norm, err := NormalizeDNSName(name + ".local"); err == nil {
					return norm
				}
			}
		}
	}
	if h, err := os.Hostname(); err == nil {
		h = strings.TrimSpace(h)
		if h != "" {
			if !strings.Contains(h, ".") {
				h += ".local"
			}
			if norm, err := NormalizeDNSName(h); err == nil {
				return norm
			}
		}
	}
	return ""
}
