package reqx

import (
	"mime"
	"net/http"

	"github.com/bakhod1r/alx"
)

// Header returns the value of the given header key.
// It uses http.Header.Get(), which returns the first value.
func Header(r *http.Request, key string) string {
	if r == nil || r.Header == nil {
		return ""
	}
	return r.Header.Get(key)
}

// Headers returns the original http.Header.
// It does NOT return a copy, so callers should not modify it.
func Headers(r *http.Request) http.Header {
	if r == nil {
		return nil
	}
	return r.Header
}

// ContentType parses the Content-Type header and returns the base media type.
// For example, "application/json; charset=utf-8" returns "application/json".
// If parsing fails, it returns the raw header value.
func ContentType(r *http.Request) string {
	if r == nil || r.Header == nil {
		return ""
	}
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		return ""
	}

	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return ct // fallback to raw
	}
	return mediaType
}

// UserAgent returns the User-Agent header value.
func UserAgent(r *http.Request) string {
	if r == nil {
		return ""
	}
	return r.UserAgent()
}

// Referer returns the Referer header value.
func Referer(r *http.Request) string {
	if r == nil {
		return ""
	}
	return r.Referer()
}

// AcceptLanguage returns the raw Accept-Language header value.
func AcceptLanguage(r *http.Request) string {
	if r == nil || r.Header == nil {
		return ""
	}
	return r.Header.Get("Accept-Language")
}

// Languages parses and sorts the Accept-Language header using alx.
func Languages(r *http.Request) []alx.Language {
	if r == nil {
		return nil
	}
	return alx.Languages(r)
}

// PreferredLanguage returns the base language of the highest preferred language tag.
func PreferredLanguage(r *http.Request) string {
	if r == nil {
		return ""
	}
	return alx.FromRequest(r).Language
}
