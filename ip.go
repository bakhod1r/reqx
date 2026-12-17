package reqx

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// IP returns the remote IP address, stripped of the port.
// If RemoteAddr does not contain a port, it is returned as-is.
func IP(r *http.Request) string {
	if r == nil {
		return ""
	}
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

// parseIP validates an IP string and returns its canonical textual form.
// Zone identifiers ("fe80::1%eth0") and bracketed IPv6 ("[::1]") are accepted.
// It returns an empty string if the value is not a valid IP address.
func parseIP(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if len(s) > 1 && s[0] == '[' && s[len(s)-1] == ']' {
		s = s[1 : len(s)-1]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	return addr.String()
}

// ClientIP returns the client's IP address by looking at proxy headers.
// It checks X-Forwarded-For (returns the first/leftmost IP), then X-Real-IP,
// and falls back to RemoteAddr. Values that are not valid IP addresses are
// skipped, so the result is always either a valid IP or an empty string.
//
// WARNING: This function trusts proxy headers blindly, and those headers can be
// set by any client. Do NOT use it for rate limiting, banning, access control or
// audit logging unless the application is behind a reverse proxy that always
// overwrites them. Use ClientIPTrusted for those cases.
func ClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}

	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		for _, part := range strings.Split(xff, ",") {
			if ip := parseIP(part); ip != "" {
				return ip
			}
		}
	}

	if ip := parseIP(r.Header.Get("X-Real-IP")); ip != "" {
		return ip
	}

	return parseIP(IP(r))
}

// ClientIPTrusted works like ClientIP, but only accepts IPs forwarded by trusted
// proxies. If the direct peer (RemoteAddr) is not within one of the trusted
// prefixes, proxy headers are ignored entirely and RemoteAddr is returned.
//
// Otherwise X-Forwarded-For is walked from right to left and the first hop that
// is not a trusted proxy is returned as the client IP. A malformed entry is
// treated as untrusted and terminates the walk: the closest trusted hop seen so
// far is returned instead, so a client cannot inject an arbitrary value.
//
// The returned value is always a valid IP address, or an empty string.
func ClientIPTrusted(r *http.Request, trusted []netip.Prefix) string {
	if r == nil {
		return ""
	}

	remoteIP := parseIP(IP(r))
	if remoteIP == "" {
		return ""
	}
	remoteAddr, err := netip.ParseAddr(remoteIP)
	if err != nil {
		return ""
	}

	// The direct connection itself must come from a trusted proxy before any
	// forwarding header may be believed.
	if !isTrustedAddr(remoteAddr, trusted) {
		return remoteIP
	}

	// Closest known-trusted hop; used when the chain turns out to be malformed.
	closest := remoteIP

	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		if ip := parseIP(r.Header.Get("X-Real-IP")); ip != "" {
			return ip
		}
		return remoteIP
	}

	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		ipStr := parseIP(parts[i])
		if ipStr == "" {
			// Malformed hop: untrustworthy. Stop and report the last good hop
			// rather than echoing attacker-controlled input.
			return closest
		}

		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			return closest
		}

		if !isTrustedAddr(addr, trusted) {
			return ipStr
		}
		closest = ipStr
	}

	// Every hop in the chain was a trusted proxy; the leftmost one is the best
	// available answer.
	return closest
}

func isTrustedAddr(addr netip.Addr, trusted []netip.Prefix) bool {
	// Prefix.Contains reports false for a mismatched address family and for
	// 4-in-6 addresses, so unmap first.
	addr = addr.Unmap()
	for _, prefix := range trusted {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}
