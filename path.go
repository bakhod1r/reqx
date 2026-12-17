package reqx

import (
	"net/http"
)

// Path returns the requested URL path.
// If r or r.URL is nil, it returns an empty string.
func Path(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	return r.URL.Path
}

// PathValue returns the value of the URL path wildcard or named parameter.
// This is a wrapper around Go 1.22's r.PathValue().
// If r is nil, it returns an empty string.
func PathValue(r *http.Request, name string) string {
	if r == nil {
		return ""
	}
	return r.PathValue(name)
}

// PathParams extracts multiple path parameters from the request and
// returns them as a map.
func PathParams(r *http.Request, names ...string) map[string]string {
	if r == nil {
		return nil
	}
	m := make(map[string]string, len(names))
	for _, name := range names {
		m[name] = r.PathValue(name)
	}
	return m
}
