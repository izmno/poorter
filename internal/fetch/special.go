package fetch

import (
	"net"
)

// specialUseV4 and specialUseV6 list IANA special-purpose ranges from
// RFC 6890, plus multicast, which is not a destination for metadata fetches.
// IPv4 and IPv6 lists stay separate because Go treats IPv4 addresses as
// contained in ::ffff:0:0/96.
var specialUseV4 = mustCIDRs(
	"0.0.0.0/8",          // this host on this network
	"10.0.0.0/8",         // private-use
	"100.64.0.0/10",      // shared address space
	"127.0.0.0/8",        // loopback
	"169.254.0.0/16",     // link-local
	"172.16.0.0/12",      // private-use
	"192.0.0.0/24",       // IETF protocol assignments
	"192.0.2.0/24",       // documentation TEST-NET-1
	"192.88.99.0/24",     // 6to4 relay anycast
	"192.168.0.0/16",     // private-use
	"198.18.0.0/15",      // benchmarking
	"198.51.100.0/24",    // documentation TEST-NET-2
	"203.0.113.0/24",     // documentation TEST-NET-3
	"224.0.0.0/4",        // multicast
	"240.0.0.0/4",        // reserved
	"255.255.255.255/32", // limited broadcast
)

var specialUseV6 = mustCIDRs(
	"::1/128",        // loopback
	"::/128",         // unspecified
	"::ffff:0:0/96",  // IPv4-mapped
	"64:ff9b::/96",   // IPv4-IPv6 translation
	"100::/64",       // discard-only
	"2001::/23",      // IETF protocol assignments
	"2001::/32",      // TEREDO
	"2001:2::/48",    // benchmarking
	"2001:db8::/32",  // documentation
	"2001:10::/28",   // deprecated ORCHID
	"2002::/16",      // 6to4
	"fc00::/7",       // unique-local
	"fe80::/10",      // link-local unicast
	"ff00::/8",       // multicast
	"fec0::/10",      // deprecated site-local
	"::/96",          // deprecated IPv4-compatible
	"2001:20::/28",   // ORCHIDv2
	"64:ff9b:1::/48", // local-use IPv4/IPv6 translation
)

func mustCIDRs(cidrs ...string) []*net.IPNet {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, cidr := range cidrs {
		_, n, err := net.ParseCIDR(cidr)
		if err != nil {
			panic("fetch: invalid special-use CIDR " + cidr)
		}
		nets = append(nets, n)
	}
	return nets
}

// specialUse reports whether ip is a special-purpose, private, loopback,
// link-local, multicast, or otherwise non-public address. IPv4-mapped and
// IPv4-compatible IPv6 addresses are classified by their embedded IPv4
// address as well as by the IPv6 special-purpose ranges.
func specialUse(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		return specialUse4(v4)
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return true
	}
	if mapped := ipv4FromMappedOrCompatible(ip16); mapped != nil {
		if specialUse4(mapped) {
			return true
		}
	}
	for _, n := range specialUseV6 {
		if n.Contains(ip16) {
			return true
		}
	}
	return ip16.IsMulticast() || ip16.IsLinkLocalUnicast() || ip16.IsLinkLocalMulticast() || ip16.IsLoopback() || ip16.IsPrivate() || ip16.IsUnspecified()
}

func specialUse4(ip net.IP) bool {
	if ip == nil {
		return true
	}
	v4 := ip.To4()
	if v4 == nil {
		return true
	}
	for _, n := range specialUseV4 {
		if n.Contains(v4) {
			return true
		}
	}
	return v4.IsMulticast() || v4.IsLinkLocalUnicast() || v4.IsLinkLocalMulticast() || v4.IsLoopback() || v4.IsPrivate() || v4.IsUnspecified() || v4.IsInterfaceLocalMulticast()
}

func ipv4FromMappedOrCompatible(ip16 net.IP) net.IP {
	if ip16 == nil || len(ip16) != net.IPv6len {
		return nil
	}
	// IPv4-mapped: ::ffff:a.b.c.d
	if isZeros(ip16[0:10]) && ip16[10] == 0xff && ip16[11] == 0xff {
		return net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15])
	}
	// Deprecated IPv4-compatible: ::a.b.c.d, excluding :: and ::1.
	if isZeros(ip16[0:12]) && (ip16[12] != 0 || ip16[13] != 0 || ip16[14] != 0 || (ip16[15] != 0 && ip16[15] != 1)) {
		return net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15])
	}
	return nil
}

func isZeros(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
