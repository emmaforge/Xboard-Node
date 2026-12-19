package kernel

import (
	"net"
	"strings"
)

// NormalizeDeviceIP canonicalizes a source address for device counting.
//
// IPv4 addresses are returned unchanged (in canonical form). IPv6
// addresses are collapsed to their /64 network address: a single device
// with IPv6 privacy extensions rotates through many addresses inside one
// /64, and counting each full address as a separate device wrongly trips
// the device limit for ordinary IPv6 users. Collapsing to /64 matches how
// residential IPv6 is normally delegated (one /64 per household/device
// network) and keeps counting consistent across nodes, since the panel
// aggregates the same canonical values.
//
// The trade-off is deliberate: several genuinely distinct devices sharing
// one /64 (e.g. behind the same IPv6 prefix) count as a single device.
// That under-counts in shared-prefix environments, but the previous
// behaviour over-counted every IPv6 device, which is the worse failure
// for a limit meant to bound devices, not addresses.
//
// Unparseable input is returned unchanged so callers never lose the
// original value for logging or reporting.
func NormalizeDeviceIP(s string) string {
	s = strings.TrimSpace(s)
	ip := net.ParseIP(s)
	if ip == nil {
		return s
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String()
}

// DualStackDeviceCount counts devices in a set of canonical device IPs
// (NormalizeDeviceIP output), pairing dual-stack addresses: one
// physical device on a dual-stack network appears as one IPv4 address
// plus one IPv6 /64, and counting both tripped device limits for
// ordinary users. IP data alone cannot prove which v4/v6 addresses
// share a device, so this is a bounded heuristic: addresses pair
// one-to-one across stacks, i.e. the count is max(v4, v6). It never
// drops below the larger single-stack count, so single-stack sharing
// is unaffected and at most half the addresses can be discounted.
// The panel implements the identical rule for online_count, alerts,
// alivelist, and the dashboard, so admission and display agree.
func DualStackDeviceCount(ips map[string]bool) int {
	v4, v6 := 0, 0
	for ip := range ips {
		if strings.Contains(ip, ":") {
			v6++
		} else {
			v4++
		}
	}
	if v6 > v4 {
		return v6
	}
	return v4
}

// DualStackAdmits reports whether adding candidate (canonical form,
// not already in ips) keeps the dual-stack device count within limit.
func DualStackAdmits(ips map[string]bool, candidate string, limit int) bool {
	if ips[candidate] {
		return true
	}
	withCandidate := make(map[string]bool, len(ips)+1)
	for ip := range ips {
		withCandidate[ip] = true
	}
	withCandidate[candidate] = true
	return DualStackDeviceCount(withCandidate) <= limit
}
