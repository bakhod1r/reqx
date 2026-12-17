package reqx_test

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bakhod1r/reqx"
)

func TestIsTLS(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	if reqx.IsTLS(req) {
		t.Error("IsTLS should be false")
	}
	req.TLS = &tls.ConnectionState{}
	if !reqx.IsTLS(req) {
		t.Error("IsTLS should be true")
	}
	if reqx.IsTLS(nil) {
		t.Error("IsTLS nil failed")
	}
}

func TestTLSVersion(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.TLS = &tls.ConnectionState{
		Version:     tls.VersionTLS13,
		CipherSuite: tls.TLS_AES_128_GCM_SHA256,
		ServerName:  "example.com",
	}

	if reqx.TLSVersion(req) != tls.VersionTLS13 {
		t.Error("TLSVersion failed")
	}
	if reqx.TLSCipherSuite(req) != tls.TLS_AES_128_GCM_SHA256 {
		t.Error("TLSCipherSuite failed")
	}
	if reqx.TLSServerName(req) != "example.com" {
		t.Error("TLSServerName failed")
	}

	if reqx.TLSVersion(nil) != 0 || reqx.TLSCipherSuite(nil) != 0 || reqx.TLSServerName(nil) != "" {
		t.Error("TLS nil failed")
	}
}

func TestForwardedProto(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.TLS = &tls.ConnectionState{}
	req.Header.Set("Forwarded", "for=192.0.2.60;proto=https;by=203.0.113.43")
	if reqx.ForwardedProto(req) != "https" {
		t.Error("ForwardedProto Forwarded failed")
	}

	req2 := httptest.NewRequest("GET", "/", nil)
	req2.Header.Set("X-Forwarded-Proto", "HTTPS, http")
	if reqx.ForwardedProto(req2) != "https" {
		t.Error("ForwardedProto XFP failed")
	}

	req3 := httptest.NewRequest("GET", "http://test.com", nil)
	if reqx.ForwardedProto(req3) != "http" {
		t.Error("ForwardedProto URL fallback failed")
	}

	if reqx.ForwardedProto(nil) != "" {
		t.Error("ForwardedProto nil failed")
	}
}
