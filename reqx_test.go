package reqx_test

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bakhod1r/reqx"
)

func TestExtract(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "https://example.com/api/v1/users?active=true", nil)
	req.Header.Set("User-Agent", "Go-http-client/1.1")
	req.Header.Set("Referer", "https://google.com")
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Accept-Language", "uz-UZ, uz;q=0.9, en-US;q=0.8, en;q=0.7")
	req.RemoteAddr = "192.168.1.10:12345"
	req.TLS = &tls.ConnectionState{} // Simulate TLS

	info := reqx.Extract(req)

	if info.Method != http.MethodPost {
		t.Errorf("expected POST, got %s", info.Method)
	}
	if info.Path != "/api/v1/users" {
		t.Errorf("expected /api/v1/users, got %s", info.Path)
	}
	if info.Query != "active=true" {
		t.Errorf("expected active=true, got %s", info.Query)
	}
	if info.UserAgent != "Go-http-client/1.1" {
		t.Errorf("expected User-Agent, got %s", info.UserAgent)
	}
	if info.Referer != "https://google.com" {
		t.Errorf("expected Referer, got %s", info.Referer)
	}
	if info.ContentType != "application/json" {
		t.Errorf("expected application/json, got %s", info.ContentType)
	}
	if info.AcceptLanguage != "uz-UZ, uz;q=0.9, en-US;q=0.8, en;q=0.7" {
		t.Errorf("expected Accept-Language header, got %s", info.AcceptLanguage)
	}
	if info.Language != "uz" {
		t.Errorf("expected uz, got %s", info.Language)
	}
	if !info.TLS {
		t.Errorf("expected TLS true, got false")
	}
}

func TestExtract_Nil(t *testing.T) {
	info := reqx.Extract(nil)
	if info.Method != "" {
		t.Errorf("expected empty string, got %s", info.Method)
	}
}

func TestExtract_NilURL(t *testing.T) {
	req := &http.Request{Method: http.MethodGet}
	info := reqx.Extract(req)
	if info.URL != "" {
		t.Errorf("expected empty string, got %s", info.URL)
	}
}
