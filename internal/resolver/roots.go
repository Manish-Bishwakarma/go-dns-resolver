package resolver

import "net/netip"

// rootHints are the IPv4 addresses of the 13 root servers (a-m.root-servers.net).
// Every lookup starts here. The list changes very rarely; the official copy is
// at https://www.iana.org/domains/root/servers
//
// Note: b.root-servers.net moved from 199.9.14.201 to 170.247.170.2 in November 2023
var rootHints = []string{
	"198.41.0.4",     // a.root-servers.net
	"170.247.170.2",  // b.root-servers.net
	"192.33.4.12",    // c.root-servers.net
	"199.7.91.13",    // d.root-servers.net
	"192.203.230.10", // e.root-servers.net
	"192.5.5.241",    // f.root-servers.net
	"192.112.36.4",   // g.root-servers.net
	"198.97.190.53",  // h.root-servers.net
	"192.36.148.17",  // i.root-servers.net
	"192.58.128.30",  // j.root-servers.net
	"193.0.14.129",   // k.root-servers.net
	"199.7.83.42",    // l.root-servers.net
	"202.12.27.33",   // m.root-servers.net
}

// DefaultRoots returns the root server addresses as netip.Addr values.
func DefaultRoots() []netip.Addr {
	addrs := make([]netip.Addr, 0, len(rootHints))
	for _, s := range rootHints {
		addrs = append(addrs, netip.MustParseAddr(s))
	}
	return addrs
}
