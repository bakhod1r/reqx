package reqx_test

import (
	"net/http"
	"net/netip"
	"testing"

	"github.com/bakhod1r/reqx"
)

func TestIP(t *testing.T) {
	req := &http.Request{RemoteAddr: "192.168.1.1:12345"}
	if reqx.IP(req) != "192.168.1.1" {
		t.Error("IP failed")
	}

	reqNoPort := &http.Request{RemoteAddr: "192.168.1.1"}
	if reqx.IP(reqNoPort) != "192.168.1.1" {
		t.Error("IP no port failed")
	}

	if reqx.IP(nil) != "" {
		t.Error("IP nil failed")
	}
}

func TestClientIP(t *testing.T) {
	req := &http.Request{Header: make(http.Header), RemoteAddr: "1.1.1.1:80"}
	if reqx.ClientIP(req) != "1.1.1.1" {
		t.Error("ClientIP default failed")
	}

	req.Header.Set("X-Real-IP", "2.2.2.2")
	if reqx.ClientIP(req) != "2.2.2.2" {
		t.Error("ClientIP X-Real-IP failed")
	}

	req.Header.Set("X-Forwarded-For", "3.3.3.3, 4.4.4.4")
	if reqx.ClientIP(req) != "3.3.3.3" {
		t.Error("ClientIP X-Forwarded-For failed")
	}

	if reqx.ClientIP(nil) != "" {
		t.Error("ClientIP nil failed")
	}
}

func TestClientIPTrusted(t *testing.T) {
	trusted := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}

	// Case 1: Direct connection from untrusted IP
	req := &http.Request{Header: make(http.Header), RemoteAddr: "8.8.8.8:1234"}
	req.Header.Set("X-Forwarded-For", "1.1.1.1")
	if reqx.ClientIPTrusted(req, trusted) != "8.8.8.8" {
		t.Errorf("expected 8.8.8.8 (ignored header because direct IP untrusted)")
	}

	// Case 2: Direct connection from trusted IP, no headers
	req2 := &http.Request{Header: make(http.Header), RemoteAddr: "10.1.2.3:1234"}
	if reqx.ClientIPTrusted(req2, trusted) != "10.1.2.3" {
		t.Errorf("expected 10.1.2.3")
	}

	// Case 3: Trusted proxy, X-Real-IP present
	req3 := &http.Request{Header: make(http.Header), RemoteAddr: "10.1.2.3:1234"}
	req3.Header.Set("X-Real-IP", "2.2.2.2")
	if reqx.ClientIPTrusted(req3, trusted) != "2.2.2.2" {
		t.Errorf("expected 2.2.2.2")
	}

	// Case 4: Trusted proxy, X-Forwarded-For present (rightmost is untrusted)
	req4 := &http.Request{Header: make(http.Header), RemoteAddr: "10.1.2.3:1234"}
	req4.Header.Set("X-Forwarded-For", "1.1.1.1, 2.2.2.2")
	if reqx.ClientIPTrusted(req4, trusted) != "2.2.2.2" {
		t.Errorf("expected 2.2.2.2 (first untrusted from right)")
	}

	// Case 5: Trusted proxy, multiple X-Forwarded-For, some trusted
	req5 := &http.Request{Header: make(http.Header), RemoteAddr: "10.1.2.3:1234"}
	req5.Header.Set("X-Forwarded-For", "3.3.3.3, 192.168.1.5, 10.0.0.5")
	if reqx.ClientIPTrusted(req5, trusted) != "3.3.3.3" {
		t.Errorf("expected 3.3.3.3 (first untrusted from right)")
	}

	// Case 6: All proxies in chain are trusted
	req6 := &http.Request{Header: make(http.Header), RemoteAddr: "10.1.2.3:1234"}
	req6.Header.Set("X-Forwarded-For", "192.168.1.1, 192.168.1.2")
	if reqx.ClientIPTrusted(req6, trusted) != "192.168.1.1" {
		t.Errorf("expected 192.168.1.1 (all trusted, return leftmost)")
	}

	if reqx.ClientIPTrusted(nil, trusted) != "" {
		t.Error("ClientIPTrusted nil failed")
	}
}

func TestClientIP_RejectsMalformedValues(t *testing.T) {
	req := &http.Request{Header: make(http.Header), RemoteAddr: "1.1.1.1:80"}

	// A spoofed, non-IP value must never be echoed back to the caller.
	req.Header.Set("X-Forwarded-For", "not-an-ip")
	if got := reqx.ClientIP(req); got != "1.1.1.1" {
		t.Errorf("malformed XFF: got %q, want fallback 1.1.1.1", got)
	}

	// The first valid entry in the chain wins.
	req.Header.Set("X-Forwarded-For", "garbage, 5.5.5.5")
	if got := reqx.ClientIP(req); got != "5.5.5.5" {
		t.Errorf("partially malformed XFF: got %q, want 5.5.5.5", got)
	}

	req.Header.Del("X-Forwarded-For")
	req.Header.Set("X-Real-IP", "bogus")
	if got := reqx.ClientIP(req); got != "1.1.1.1" {
		t.Errorf("malformed X-Real-IP: got %q, want fallback 1.1.1.1", got)
	}

	// Bracketed IPv6 is accepted and normalised.
	req.Header.Set("X-Real-IP", "[2001:db8::1]")
	if got := reqx.ClientIP(req); got != "2001:db8::1" {
		t.Errorf("bracketed IPv6: got %q, want 2001:db8::1", got)
	}
}

func TestClientIPTrusted_MalformedHopDoesNotLeak(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	req := &http.Request{Header: make(http.Header), RemoteAddr: "10.0.0.1:80"}

	// Attacker appends garbage as the right-most hop; the walk must stop at the
	// closest trusted hop instead of returning the injected value.
	req.Header.Set("X-Forwarded-For", "9.9.9.9, junk")
	if got := reqx.ClientIPTrusted(req, trusted); got != "10.0.0.1" {
		t.Errorf("malformed last hop: got %q, want 10.0.0.1", got)
	}

	// A well-formed chain still resolves to the first untrusted hop.
	req.Header.Set("X-Forwarded-For", "9.9.9.9, 10.0.0.2")
	if got := reqx.ClientIPTrusted(req, trusted); got != "9.9.9.9" {
		t.Errorf("valid chain: got %q, want 9.9.9.9", got)
	}

	// Untrusted peer: headers are ignored entirely.
	untrusted := &http.Request{Header: make(http.Header), RemoteAddr: "8.8.8.8:80"}
	untrusted.Header.Set("X-Forwarded-For", "9.9.9.9")
	if got := reqx.ClientIPTrusted(untrusted, trusted); got != "8.8.8.8" {
		t.Errorf("untrusted peer: got %q, want 8.8.8.8", got)
	}
}
