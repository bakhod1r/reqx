package reqx_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bakhod1r/reqx"
)

func TestCookies(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: "123"})

	if reqx.Cookie(req, "session") != "123" {
		t.Error("Cookie failed")
	}
	if reqx.Cookie(req, "missing") != "" {
		t.Error("Cookie missing failed")
	}
	if !reqx.HasCookie(req, "session") {
		t.Error("HasCookie failed")
	}
	if len(reqx.Cookies(req)) != 1 {
		t.Error("Cookies len failed")
	}

	if reqx.Cookie(nil, "x") != "" || reqx.HasCookie(nil, "x") || reqx.Cookies(nil) != nil {
		t.Error("Cookies nil failed")
	}
}
