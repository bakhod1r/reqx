package reqx

import (
	"net/http"
)

// Info represents the extracted information from an HTTP request.
type Info struct {
	Method string
	// URL is the absolute request URL as reconstructed by FullURL. The scheme
	// comes from r.TLS, not from proxy headers.
	URL            string
	Path           string
	Query          string
	Headers        http.Header // Reference to the original headers, do not modify.
	Host           string
	RemoteAddr     string
	UserAgent      string
	Referer        string
	ContentType    string
	AcceptLanguage string
	Language       string
	ContentLength  int64
	Protocol       string
	TLS            bool
}

// Extract parses the *http.Request and returns an Info struct containing
// all extracted details. It is nil-safe.
func Extract(r *http.Request) Info {
	if r == nil {
		return Info{}
	}

	info := Info{
		Method:        r.Method,
		Headers:       r.Header,
		Host:          r.Host,
		RemoteAddr:    r.RemoteAddr,
		ContentLength: r.ContentLength,
		Protocol:      r.Proto,
		TLS:           r.TLS != nil,
	}

	if r.URL != nil {
		info.Path = r.URL.Path
		info.Query = r.URL.RawQuery
	}
	info.URL = FullURL(r)

	if r.Header != nil {
		info.UserAgent = r.Header.Get("User-Agent")
		info.Referer = r.Header.Get("Referer")
		info.ContentType = ContentType(r)
		info.AcceptLanguage = AcceptLanguage(r)
		info.Language = PreferredLanguage(r)
	}

	return info
}
