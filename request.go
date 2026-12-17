package reqx

import (
	"net/http"
)

// Method returns the HTTP method (e.g. GET, POST).
// If r is nil, it returns an empty string.
func Method(r *http.Request) string {
	if r == nil {
		return ""
	}
	return r.Method
}

// FullURL reconstructs the absolute URL of an incoming request.
//
// Server requests carry no scheme or host in r.URL, so the scheme is derived
// from r.TLS and the host from r.Host. Proxy headers such as X-Forwarded-Proto
// are deliberately NOT consulted, since a client can set them; use
// ForwardedProto explicitly when running behind a trusted reverse proxy.
//
// If r is nil, or the host is unknown, the request URI is returned on its own.
func FullURL(r *http.Request) string {
	if r == nil {
		return ""
	}

	var uri string
	if r.URL != nil {
		u := *r.URL
		u.Scheme = ""
		u.Host = ""
		u.User = nil
		uri = u.String()
	}

	if r.Host == "" {
		return uri
	}

	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host + uri
}

// Protocol returns the protocol version for incoming requests.
// E.g., "HTTP/1.1", "HTTP/2.0".
// If r is nil, it returns an empty string.
func Protocol(r *http.Request) string {
	if r == nil {
		return ""
	}
	return r.Proto
}
