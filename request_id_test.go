package reqx_test

import (
	"net/http/httptest"
	"testing"

	"github.com/bakhod1r/reqx"
)

func TestRequestID(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("X-Request-ID", "123")

	if reqx.RequestID(req) != "123" {
		t.Error("RequestID failed")
	}

	req2 := httptest.NewRequest("GET", "/", nil)
	req2.Header.Set("X-Correlation-ID", "456")
	if reqx.RequestID(req2) != "456" {
		t.Error("RequestID fallback failed")
	}

	id := reqx.GenerateRequestID()
	if len(id) != 32 {
		t.Error("GenerateRequestID len failed")
	}

	if reqx.RequestID(nil) != "" {
		t.Error("RequestID nil failed")
	}
}
