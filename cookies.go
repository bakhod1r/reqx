package reqx

import (
	"net/http"
)

// Cookie returns the value of the named cookie.
// If the cookie is not found or r is nil, it returns an empty string.
func Cookie(r *http.Request, name string) string {
	if r == nil {
		return ""
	}
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}

// Cookies returns all cookies from the request.
// If r is nil, it returns nil.
func Cookies(r *http.Request) []*http.Cookie {
	if r == nil {
		return nil
	}
	return r.Cookies()
}

// HasCookie reports whether a cookie with the given name exists.
func HasCookie(r *http.Request, name string) bool {
	if r == nil {
		return false
	}
	_, err := r.Cookie(name)
	return err == nil
}
