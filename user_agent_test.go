package reqx_test

import (
	"net/http/httptest"
	"testing"

	"github.com/bakhod1r/reqx"
)

const (
	chromeUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36"
	iphoneUA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1"
	botUA    = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
)

func TestUA(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("User-Agent", chromeUA)

	c := reqx.UA(req)
	if c == nil {
		t.Fatal("UA returned nil for a valid request")
	}
	if c.Browser.Name == "" {
		t.Errorf("browser not detected: %+v", c.Browser)
	}

	if reqx.UA(nil) != nil {
		t.Error("UA(nil) should be nil")
	}
}

func TestUAHelpers(t *testing.T) {
	tests := []struct {
		name     string
		ua       string
		bot      bool
		mobile   bool
		browser  string
		osFamily string
	}{
		{name: "chrome on macOS", ua: chromeUA, browser: "Chrome", osFamily: "macOS"},
		{name: "safari on iPhone", ua: iphoneUA, mobile: true, osFamily: "iOS"},
		{name: "googlebot", ua: botUA, bot: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			req.Header.Set("User-Agent", tt.ua)

			if got := reqx.IsBot(req); got != tt.bot {
				t.Errorf("IsBot: got %v, want %v", got, tt.bot)
			}
			if got := reqx.IsMobile(req); got != tt.mobile {
				t.Errorf("IsMobile: got %v, want %v", got, tt.mobile)
			}
			if tt.browser != "" {
				if name, _ := reqx.Browser(req); name != tt.browser {
					t.Errorf("Browser: got %q, want %q", name, tt.browser)
				}
			}
			if tt.osFamily != "" {
				if family, _ := reqx.OS(req); family != tt.osFamily {
					t.Errorf("OS: got %q, want %q", family, tt.osFamily)
				}
			}
		})
	}
}

func TestUAHelpers_NilAndEmpty(t *testing.T) {
	if reqx.IsBot(nil) || reqx.IsMobile(nil) {
		t.Error("nil request should not be reported as bot or mobile")
	}
	if name, ver := reqx.Browser(nil); name != "" || ver != "" {
		t.Errorf("Browser(nil): got %q %q", name, ver)
	}
	if family, ver := reqx.OS(nil); family != "" || ver != "" {
		t.Errorf("OS(nil): got %q %q", family, ver)
	}

	// A request with no User-Agent must not panic and must not claim a browser.
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Del("User-Agent")
	if name, _ := reqx.Browser(req); name != "" {
		t.Errorf("empty UA reported browser %q", name)
	}
}

func TestUA_ClientHintsWin(t *testing.T) {
	// Client Hints say mobile; the legacy string does not mention it.
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("User-Agent", chromeUA)
	req.Header.Set("Sec-CH-UA-Mobile", "?1")

	if !reqx.IsMobile(req) {
		t.Error("Sec-CH-UA-Mobile: ?1 should make IsMobile true")
	}
}

func BenchmarkUA(b *testing.B) {
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("User-Agent", chromeUA)

	b.ReportAllocs()
	for b.Loop() {
		_ = reqx.UA(req)
	}
}
