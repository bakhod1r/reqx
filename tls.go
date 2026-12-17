package reqx

import (
	"net/http"
	"strings"
)

// IsTLS reports whether the request was received over TLS.
// It checks r.TLS. Note: It does not check X-Forwarded-Proto.
func IsTLS(r *http.Request) bool {
	if r == nil {
		return false
	}
	return r.TLS != nil
}

// TLSVersion returns the TLS version of the connection (e.g., tls.VersionTLS12).
// Returns 0 if the request is not over TLS or if r is nil.
func TLSVersion(r *http.Request) uint16 {
	if r == nil || r.TLS == nil {
		return 0
	}
	return r.TLS.Version
}

// TLSCipherSuite returns the TLS cipher suite used for the connection.
// Returns 0 if the request is not over TLS or if r is nil.
func TLSCipherSuite(r *http.Request) uint16 {
	if r == nil || r.TLS == nil {
		return 0
	}
	return r.TLS.CipherSuite
}

// TLSServerName returns the SNI server name provided by the client.
// Returns an empty string if not available.
func TLSServerName(r *http.Request) string {
	if r == nil || r.TLS == nil {
		return ""
	}
	return r.TLS.ServerName
}

// ForwardedProto returns the protocol specified in the Forwarded or X-Forwarded-Proto header.
// It prioritizes RFC 7239 "Forwarded" header, then falls back to "X-Forwarded-Proto".
// If neither is present, it uses r.URL.Scheme (which is often empty for server requests)
// or infers from r.TLS.
func ForwardedProto(r *http.Request) string {
	if r == nil {
		return ""
	}

	// Check Forwarded header (RFC 7239)
	forwarded := r.Header.Get("Forwarded")
	if forwarded != "" {
		// Example: Forwarded: for=192.0.2.60;proto=http;by=203.0.113.43
		parts := strings.Split(forwarded, ";")
		for _, p := range parts {
			kv := strings.SplitN(strings.TrimSpace(p), "=", 2)
			if len(kv) == 2 && strings.ToLower(kv[0]) == "proto" {
				return strings.ToLower(strings.TrimSpace(kv[1]))
			}
		}
	}

	// Check X-Forwarded-Proto
	xfp := r.Header.Get("X-Forwarded-Proto")
	if xfp != "" {
		// Sometimes it can be a comma-separated list
		parts := strings.SplitN(xfp, ",", 2)
		return strings.ToLower(strings.TrimSpace(parts[0]))
	}

	// Fallback to internal checks
	if r.URL != nil && r.URL.Scheme != "" {
		return r.URL.Scheme
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}
