package reqx_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bakhod1r/reqx"
)

func TestQuery(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/test?q=1", nil)
	q := reqx.Query(req)
	if q.Get("q") != "1" {
		t.Error("Query failed")
	}
	if len(reqx.Query(nil)) != 0 {
		t.Error("Query nil failed")
	}
	reqNoURL := &http.Request{}
	if len(reqx.Query(reqNoURL)) != 0 {
		t.Error("Query no URL failed")
	}
}

func TestQueryString(t *testing.T) {
	req := httptest.NewRequest("GET", "/?q=hello&page=2&active=true&badint=abc&badbool=xyz", nil)

	if reqx.QueryString(req, "q", "default") != "hello" {
		t.Error("QueryString failed")
	}
	if reqx.QueryString(req, "missing", "default") != "default" {
		t.Error("QueryString fallback failed")
	}
	if reqx.QueryInt(req, "page", 1) != 2 {
		t.Error("QueryInt failed")
	}
	if reqx.QueryInt(req, "missing", 1) != 1 {
		t.Error("QueryInt fallback missing failed")
	}
	if reqx.QueryInt(req, "badint", 1) != 1 {
		t.Error("QueryInt fallback bad value failed")
	}
	if reqx.QueryBool(req, "active", false) != true {
		t.Error("QueryBool failed")
	}
	if reqx.QueryBool(req, "badbool", true) != true {
		t.Error("QueryBool fallback failed")
	}

	if reqx.QueryString(nil, "x", "def") != "def" || reqx.QueryInt(nil, "x", 0) != 0 || reqx.QueryBool(nil, "x", true) != true {
		t.Error("Query nil failed")
	}
}
