package reqx_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bakhod1r/reqx"
)

func TestPath(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/test?q=1", nil)
	if reqx.Path(req) != "/test" {
		t.Error("Path failed")
	}
	if reqx.Path(nil) != "" {
		t.Error("Path nil failed")
	}
	reqNoURL := &http.Request{}
	if reqx.Path(reqNoURL) != "" {
		t.Error("Path no URL failed")
	}
}

func TestPathValue(t *testing.T) {
	req := httptest.NewRequest("GET", "/users/123", nil)
	req.SetPathValue("id", "123")

	if reqx.PathValue(req, "id") != "123" {
		t.Error("PathValue failed")
	}
	params := reqx.PathParams(req, "id", "missing")
	if params["id"] != "123" || params["missing"] != "" {
		t.Error("PathParams failed")
	}

	if reqx.PathValue(nil, "x") != "" || reqx.PathParams(nil) != nil {
		t.Error("PathValue nil failed")
	}
}
