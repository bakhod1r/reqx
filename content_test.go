package reqx_test

import (
	"net/http/httptest"
	"testing"

	"github.com/bakhod1r/reqx"
)

func TestContent(t *testing.T) {
	req := httptest.NewRequest("POST", "/", nil)
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Accept", "application/json, text/plain")

	if !reqx.IsJSON(req) {
		t.Error("IsJSON failed")
	}
	if reqx.IsForm(req) || reqx.IsMultipart(req) {
		t.Error("IsForm/IsMultipart failed")
	}
	if reqx.Charset(req) != "utf-8" {
		t.Error("Charset failed")
	}
	if !reqx.AcceptsJSON(req) {
		t.Error("AcceptsJSON failed")
	}

	if reqx.IsJSON(nil) || reqx.IsForm(nil) || reqx.IsMultipart(nil) || reqx.Charset(nil) != "" {
		t.Error("Content nil failed")
	}

	// No Accept header means no restriction, so a nil request accepts JSON.
	if !reqx.AcceptsJSON(nil) {
		t.Error("AcceptsJSON(nil) should be true")
	}
}

func TestAccepts(t *testing.T) {
	tests := []struct {
		accept string
		want   bool
	}{
		{"", true},
		{"application/json", true},
		{"application/JSON", true},
		{"application/json; q=0.8", true},
		{"*/*", true},
		{"application/*", true},
		{"text/html", false},
		{"text/html, application/xml", false},
		{"application/json;q=0", false},
		{"*/*, application/json;q=0", false}, // specific rejection beats wildcard
		{"application/json, */*;q=0", true},  // specific acceptance beats wildcard
		{"application/json-seq", false},      // must not match on substring
		{"text/html;q=0.9, application/json;q=0.1", true},
	}

	for _, tt := range tests {
		req := httptest.NewRequest("GET", "/", nil)
		if tt.accept != "" {
			req.Header.Set("Accept", tt.accept)
		}
		if got := reqx.AcceptsJSON(req); got != tt.want {
			t.Errorf("Accept %q: got %v, want %v", tt.accept, got, tt.want)
		}
	}

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Accept", "text/html")
	if !reqx.Accepts(req, "text/html") {
		t.Error("Accepts(text/html) failed")
	}
	if reqx.Accepts(req, "bogus") {
		t.Error("Accepts with malformed media type should be false")
	}
}
