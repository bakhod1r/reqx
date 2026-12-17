package reqx_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bakhod1r/reqx"
)

func TestHeaderHelpers(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com", nil)
	req.Header.Set("X-Custom", "value1")
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "TestAgent/1.0")
	req.Header.Set("Referer", "http://referer.com")
	req.Header.Set("Accept-Language", "uz-UZ, uz;q=0.9, en-US;q=0.8, en;q=0.7")

	if reqx.Header(req, "X-Custom") != "value1" {
		t.Error("Header failed")
	}
	if reqx.ContentType(req) != "application/json" {
		t.Error("ContentType failed")
	}
	if reqx.UserAgent(req) != "TestAgent/1.0" {
		t.Error("UserAgent failed")
	}
	if reqx.Referer(req) != "http://referer.com" {
		t.Error("Referer failed")
	}
	h := reqx.Headers(req)
	if h.Get("X-Custom") != "value1" {
		t.Error("Headers failed")
	}

	if reqx.AcceptLanguage(req) != "uz-UZ, uz;q=0.9, en-US;q=0.8, en;q=0.7" {
		t.Error("AcceptLanguage failed")
	}

	if reqx.PreferredLanguage(req) != "uz" {
		t.Error("PreferredLanguage failed")
	}

	langs := reqx.Languages(req)
	if len(langs) == 0 || langs[0].Language != "uz" {
		t.Error("Languages failed")
	}
}

func TestHeaderHelpers_Nil(t *testing.T) {
	if reqx.Header(nil, "X") != "" {
		t.Error("Header nil failed")
	}
	if reqx.Headers(nil) != nil {
		t.Error("Headers nil failed")
	}
	if reqx.ContentType(nil) != "" {
		t.Error("ContentType nil failed")
	}
	if reqx.UserAgent(nil) != "" {
		t.Error("UserAgent nil failed")
	}
	if reqx.Referer(nil) != "" {
		t.Error("Referer nil failed")
	}
	if reqx.AcceptLanguage(nil) != "" {
		t.Error("AcceptLanguage nil failed")
	}
	if reqx.PreferredLanguage(nil) != "" {
		t.Error("PreferredLanguage nil failed")
	}
	if reqx.Languages(nil) != nil {
		t.Error("Languages nil failed")
	}

	reqNoHeader := &http.Request{}
	if reqx.Header(reqNoHeader, "X") != "" {
		t.Error("Header nil header failed")
	}
	if reqx.ContentType(reqNoHeader) != "" {
		t.Error("ContentType nil header failed")
	}
	if reqx.AcceptLanguage(reqNoHeader) != "" {
		t.Error("AcceptLanguage nil header failed")
	}
}

func TestContentType_Invalid(t *testing.T) {
	req := &http.Request{Header: make(http.Header)}
	req.Header.Set("Content-Type", "invalid-media-type/;;;")

	if reqx.ContentType(req) != "invalid-media-type/;;;" {
		t.Error("ContentType invalid should fallback to raw value")
	}
}
