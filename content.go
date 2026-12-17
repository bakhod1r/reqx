package reqx

import (
	"mime"
	"net/http"
	"strconv"
	"strings"
)

// IsJSON reports whether the request Content-Type is JSON.
func IsJSON(r *http.Request) bool {
	return ContentType(r) == "application/json"
}

// IsForm reports whether the request Content-Type is form data.
func IsForm(r *http.Request) bool {
	return ContentType(r) == "application/x-www-form-urlencoded"
}

// IsMultipart reports whether the request Content-Type is multipart/form-data.
func IsMultipart(r *http.Request) bool {
	return ContentType(r) == "multipart/form-data"
}

// AcceptsJSON reports whether the client accepts a JSON response.
//
// A missing Accept header means "anything" per RFC 9110 and therefore returns
// true, as does a "*/*" or "application/*" wildcard. An explicit "q=0" on the
// matching entry returns false.
func AcceptsJSON(r *http.Request) bool {
	return Accepts(r, "application/json")
}

// Accepts reports whether the Accept header allows the given media type, which
// must be given in "type/subtype" form. Wildcards and q-values are honoured;
// entries with q=0 are treated as explicit rejections.
//
// A nil request, or one with no Accept header, reports true: an absent Accept
// header places no restriction on the response.
func Accepts(r *http.Request, mediaType string) bool {
	if r == nil || r.Header == nil {
		return true
	}
	accept := r.Header.Get("Accept")
	if strings.TrimSpace(accept) == "" {
		return true
	}

	wantType, wantSub, ok := strings.Cut(strings.ToLower(mediaType), "/")
	if !ok {
		return false
	}

	// Most specific match wins: exact type/subtype, then type/*, then */*.
	best, bestScore := false, -1
	for _, entry := range strings.Split(accept, ",") {
		spec, params, _ := strings.Cut(entry, ";")
		spec = strings.ToLower(strings.TrimSpace(spec))
		if spec == "" {
			continue
		}

		typ, sub, ok := strings.Cut(spec, "/")
		if !ok {
			continue
		}

		var score int
		switch {
		case typ == wantType && sub == wantSub:
			score = 3
		case typ == wantType && sub == "*":
			score = 2
		case typ == "*" && sub == "*":
			score = 1
		default:
			continue
		}

		if score <= bestScore {
			continue
		}
		bestScore = score
		best = acceptQuality(params) > 0
	}

	return best
}

// acceptQuality extracts the q-value from Accept parameters, defaulting to 1.
func acceptQuality(params string) float64 {
	for _, p := range strings.Split(params, ";") {
		k, v, ok := strings.Cut(p, "=")
		if !ok || strings.ToLower(strings.TrimSpace(k)) != "q" {
			continue
		}
		q, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil {
			return 1
		}
		return q
	}
	return 1
}

// Charset returns the character set parameter from the Content-Type header.
// E.g., returns "utf-8" for "application/json; charset=utf-8".
func Charset(r *http.Request) string {
	if r == nil || r.Header == nil {
		return ""
	}
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		return ""
	}
	_, params, err := mime.ParseMediaType(ct)
	if err != nil {
		return ""
	}
	return params["charset"]
}
