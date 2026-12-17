package reqx

import (
	"net/http"
	"net/url"
	"strings"
)

// RedactedValue replaces the contents of a sensitive header or query parameter.
const RedactedValue = "[REDACTED]"

// defaultSensitiveHeaders are masked by Info.Redacted, and therefore by
// Info.String, Info.LogValue and Info.MarshalJSON.
//
// Keys are compared in canonical form (http.CanonicalHeaderKey).
var defaultSensitiveHeaders = map[string]struct{}{
	"Authorization":       {},
	"Proxy-Authorization": {},
	"Cookie":              {},
	"Set-Cookie":          {},
	"X-Api-Key":           {},
	"X-Auth-Token":        {},
	"X-Csrf-Token":        {},
}

// defaultSensitiveQueryParams are masked in Info.Query. Credentials in query
// strings are common in webhook and OAuth callback URLs.
//
// Comparison is case-insensitive.
var defaultSensitiveQueryParams = map[string]struct{}{
	"access_token":  {},
	"api_key":       {},
	"apikey":        {},
	"code":          {},
	"id_token":      {},
	"password":      {},
	"refresh_token": {},
	"secret":        {},
	"signature":     {},
	"token":         {},
}

// Redacted returns a copy of the Info with sensitive headers and query
// parameters masked, safe to hand to a logger or an audit trail.
//
// Extra header names may be supplied to mask beyond the built-in set; they are
// canonicalised, so casing does not matter. The returned Info owns its Headers
// map, so the original request headers are never modified.
//
// Redaction is name-based. It cannot catch a secret placed in a header or
// parameter this package does not know about — pass those names in explicitly.
func (i Info) Redacted(extra ...string) Info {
	out := i

	if i.Headers != nil {
		h := make(http.Header, len(i.Headers))
		for k, vs := range i.Headers {
			key := http.CanonicalHeaderKey(k)
			if _, sensitive := defaultSensitiveHeaders[key]; sensitive || matchesAny(key, extra) {
				h[key] = []string{RedactedValue}
				continue
			}
			h[key] = append([]string(nil), vs...)
		}
		out.Headers = h
	}

	out.Query = redactQuery(i.Query)
	out.URL = redactURLQuery(i.URL)
	return out
}

func matchesAny(canonicalKey string, extra []string) bool {
	for _, e := range extra {
		if http.CanonicalHeaderKey(e) == canonicalKey {
			return true
		}
	}
	return false
}

// redactQuery masks sensitive parameters in a raw query string. If the query
// cannot be parsed it is dropped entirely rather than logged as-is.
func redactQuery(raw string) string {
	if raw == "" {
		return ""
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return RedactedValue
	}

	changed := false
	for k, vs := range values {
		if _, sensitive := defaultSensitiveQueryParams[strings.ToLower(k)]; !sensitive {
			continue
		}
		for j := range vs {
			vs[j] = RedactedValue
		}
		changed = true
	}
	if !changed {
		return raw
	}
	return values.Encode()
}

func redactURLQuery(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery == "" {
		return raw
	}
	u.RawQuery = redactQuery(u.RawQuery)
	return u.String()
}
