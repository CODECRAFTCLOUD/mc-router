// Package botguard is the bot-join protection shared by mc-router (Java) and
// the NetherNet router (Bedrock): the per-server join-flood detector, the
// router state store (known-good sources, rejoin challenge, XUID caps, saved
// detector state, runtime settings) and their metrics.
package botguard

import "net/netip"

// Source returns the canonical source key and whether it may record or match
// known-good. IPv4 as is; IPv6 cut to its /64 ("2001:db8:1:2::/64"); ok=false
// for !trusted, private, loopback, link-local, unspecified, or invalid.
func Source(addr netip.Addr, trusted bool) (key string, ok bool) {
	addr = addr.Unmap()
	if !trusted || !addr.IsValid() || addr.IsPrivate() || addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() {
		return "", false
	}
	if addr.Is4() {
		return addr.String(), true
	}
	p, _ := addr.Prefix(64)
	return p.String(), true
}
