package reqx_test

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/bakhod1r/reqx"
	"github.com/bakhod1r/uax"
)

func TestMiddleware_CachesPerRequest(t *testing.T) {
	var first, second *uax.Client

	h := reqx.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := reqx.FromContext(r.Context())
		if p == nil {
			t.Fatal("no Parsed in context")
		}
		first, second = p.UA(), p.UA()
	}))

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("User-Agent", chromeUA)
	h.ServeHTTP(httptest.NewRecorder(), req)

	if first == nil {
		t.Fatal("UA not parsed")
	}
	// The same pointer proves the result was cached rather than reparsed.
	if first != second {
		t.Error("UA reparsed instead of cached")
	}
}

func TestMiddleware_Fields(t *testing.T) {
	h := reqx.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := reqx.FromContext(r.Context())

		if p.Request() != r {
			t.Error("Request() mismatch")
		}
		if p.Info().Method != "GET" {
			t.Errorf("Info().Method: %q", p.Info().Method)
		}
		if p.ClientIP() != "9.9.9.9" {
			t.Errorf("ClientIP: %q", p.ClientIP())
		}
		if p.RequestID() != "req-1" {
			t.Errorf("RequestID: %q", p.RequestID())
		}
		if p.Fingerprint() != nil {
			t.Error("no fingerprint expected without capture")
		}
		if !p.IsBot() {
			t.Error("Googlebot should be detected")
		}
		if p.IsMobile() {
			t.Error("Googlebot is not mobile")
		}
	}))

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "9.9.9.9")
	req.Header.Set("X-Request-ID", "req-1")
	req.Header.Set("User-Agent", botUA)
	h.ServeHTTP(httptest.NewRecorder(), req)
}

func TestMiddleware_TrustedProxies(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}

	handler := func(want string) http.Handler {
		return reqx.Middleware(reqx.WithTrustedProxies(trusted...))(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := reqx.FromContext(r.Context()).ClientIP(); got != want {
					t.Errorf("ClientIP: got %q, want %q", got, want)
				}
			}))
	}

	// Peer is a trusted proxy: the forwarded address is believed.
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "9.9.9.9")
	handler("9.9.9.9").ServeHTTP(httptest.NewRecorder(), req)

	// Peer is not trusted: the header is ignored entirely.
	req = httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "8.8.8.8:1234"
	req.Header.Set("X-Forwarded-For", "9.9.9.9")
	handler("8.8.8.8").ServeHTTP(httptest.NewRecorder(), req)
}

func TestMiddleware_GeneratedRequestID(t *testing.T) {
	var withOpt, withoutOpt string

	reqx.Middleware(reqx.WithGeneratedRequestID())(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			withOpt = reqx.FromContext(r.Context()).RequestID()
		})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))

	reqx.Middleware()(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			withoutOpt = reqx.FromContext(r.Context()).RequestID()
		})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))

	if len(withOpt) != 32 {
		t.Errorf("generated request ID: %q", withOpt)
	}
	if withoutOpt != "" {
		t.Errorf("request ID should stay empty without the option: %q", withoutOpt)
	}
}

func TestFrom_WithoutMiddleware(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("User-Agent", chromeUA)

	p := reqx.From(req)
	if p == nil {
		t.Fatal("From returned nil")
	}
	if p.Info().Method != "GET" {
		t.Errorf("Info: %+v", p.Info())
	}
	if p.UA() == nil {
		t.Error("UA not parsed")
	}

	// From reuses the context value when the middleware is installed.
	reqx.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reqx.From(r) != reqx.FromContext(r.Context()) {
			t.Error("From should reuse the context value")
		}
	})).ServeHTTP(httptest.NewRecorder(), req)
}

func TestParsed_NilSafe(t *testing.T) {
	var p *reqx.Parsed

	if p.Request() != nil || p.UA() != nil || p.Fingerprint() != nil {
		t.Error("nil Parsed should yield nil values")
	}
	if p.ClientIP() != "" || p.RequestID() != "" {
		t.Error("nil Parsed should yield empty strings")
	}
	if p.IsBot() || p.IsMobile() {
		t.Error("nil Parsed should report false")
	}
	if p.Info().Method != "" {
		t.Error("nil Parsed should yield a zero Info")
	}

	if reqx.From(nil).Request() != nil {
		t.Error("From(nil) should hold no request")
	}
	if reqx.FromContext(t.Context()) != nil {
		t.Error("FromContext without middleware should be nil")
	}
}

func BenchmarkParsedUACached(b *testing.B) {
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("User-Agent", chromeUA)

	var p *reqx.Parsed
	reqx.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p = reqx.FromContext(r.Context())
	})).ServeHTTP(httptest.NewRecorder(), req)

	p.UA() // warm

	b.ReportAllocs()
	for b.Loop() {
		_ = p.UA()
	}
}
