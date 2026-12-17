package reqx_test

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bakhod1r/reqx"
)

func TestMethod(t *testing.T) {
	req := httptest.NewRequest(http.MethodDelete, "http://example.com/test", nil)
	if reqx.Method(req) != http.MethodDelete {
		t.Error("Method failed")
	}
	if reqx.Method(nil) != "" {
		t.Error("Method nil failed")
	}
}

func TestProtocol(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/test", nil)
	if reqx.Protocol(req) != "HTTP/1.1" {
		t.Error("Protocol failed")
	}
	if reqx.Protocol(nil) != "" {
		t.Error("Protocol nil failed")
	}
}

func TestFullURL(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "http://example.com/users?a=1", nil)
	if got := reqx.FullURL(r); got != "http://example.com/users?a=1" {
		t.Errorf("plain: got %q", got)
	}

	// Proxy headers must not influence the scheme.
	r.Header.Set("X-Forwarded-Proto", "https")
	if got := reqx.FullURL(r); got != "http://example.com/users?a=1" {
		t.Errorf("spoofed proto: got %q, want scheme http", got)
	}

	r.TLS = &tls.ConnectionState{}
	if got := reqx.FullURL(r); got != "https://example.com/users?a=1" {
		t.Errorf("tls: got %q", got)
	}

	if got := reqx.FullURL(nil); got != "" {
		t.Errorf("nil: got %q", got)
	}
}
