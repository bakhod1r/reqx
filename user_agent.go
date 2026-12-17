package reqx

import (
	"net/http"

	"github.com/bakhod1r/uax"
)

// UA parses the request's User-Agent together with its Client Hints, fetch
// metadata and Accept headers, using github.com/bakhod1r/uax.
//
// Unlike the other helpers in this package, UA does real work: the string is
// tokenised and matched against a rule set. Call it once per request and reuse
// the result rather than calling the IsBot/IsMobile shorthands repeatedly.
//
// It returns nil if r is nil. The returned *uax.Client is never nil otherwise,
// but its Bot, AI and Automation fields are pointers that stay nil when nothing
// was detected.
func UA(r *http.Request) *uax.Client {
	if r == nil {
		return nil
	}
	return uax.ParseRequest(r)
}

// IsBot reports whether the request came from a recognised crawler or bot.
//
// Detection is signature-based: it identifies clients that say what they are.
// It is useful for routing, caching and analytics, and it is not an access
// control mechanism — anything can send any User-Agent. For that, see
// UA(r).SpoofScore and UA(r).Verdict.
func IsBot(r *http.Request) bool {
	c := UA(r)
	return c != nil && c.IsBot()
}

// IsMobile reports whether the client is a phone, per Client Hints where
// present and the User-Agent otherwise.
func IsMobile(r *http.Request) bool {
	c := UA(r)
	return c != nil && c.IsMobile()
}

// Browser returns the browser name and version, e.g. ("Chrome", "121.0.0.0").
// Both are empty when the client is not a recognised browser.
func Browser(r *http.Request) (name, version string) {
	c := UA(r)
	if c == nil {
		return "", ""
	}
	return c.Browser.Name, c.Browser.Version.String()
}

// OS returns the operating system family and version, e.g. ("macOS", "14.3").
// Both are empty when the OS could not be determined.
func OS(r *http.Request) (family, version string) {
	c := UA(r)
	if c == nil {
		return "", ""
	}
	return c.OS.Family, c.OS.Version.String()
}
