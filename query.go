package reqx

import (
	"net/http"
	"net/url"
	"strconv"
)

// Query returns the parsed query parameters.
// If r or r.URL is nil, it returns an empty url.Values.
//
// Each call re-parses RawQuery. When reading several parameters, call Query
// once and read from the returned url.Values.
func Query(r *http.Request) url.Values {
	if r == nil || r.URL == nil {
		return url.Values{}
	}
	return r.URL.Query()
}

// QueryString returns the query parameter value for the given key.
// If the key is not present or the request is nil, it returns the fallback value.
// A key present with an empty value returns that empty value, not the fallback.
func QueryString(r *http.Request, key string, fallback string) string {
	if r == nil || r.URL == nil {
		return fallback
	}
	q := r.URL.Query()
	if !q.Has(key) {
		return fallback
	}
	return q.Get(key)
}

// QueryInt returns the query parameter value for the given key parsed as an int.
// If the key is not present, parsing fails, or the request is nil, it returns the fallback value.
func QueryInt(r *http.Request, key string, fallback int) int {
	val := QueryString(r, key, "")
	if val == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(val)
	if err != nil {
		return fallback
	}
	return parsed
}

// QueryBool returns the query parameter value for the given key parsed as a bool.
// It accepts 1, t, T, TRUE, true, True, 0, f, F, FALSE, false, False.
// If the key is not present, parsing fails, or the request is nil, it returns the fallback value.
func QueryBool(r *http.Request, key string, fallback bool) bool {
	val := QueryString(r, key, "")
	if val == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(val)
	if err != nil {
		return fallback
	}
	return parsed
}
