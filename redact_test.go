package reqx_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bakhod1r/reqx"
)

func TestRedacted(t *testing.T) {
	req := httptest.NewRequest("GET", "http://example.com/pay?token=abc123&page=2", nil)
	req.Header.Set("Authorization", "Bearer supersecret")
	req.Header.Set("cookie", "session=deadbeef")
	req.Header.Set("X-Trace-Id", "t-1")
	req.Header.Set("X-Internal-Secret", "nope")

	info := reqx.Extract(req)
	red := info.Redacted("x-internal-secret")

	for _, k := range []string{"Authorization", "Cookie", "X-Internal-Secret"} {
		if got := red.Headers.Get(k); got != reqx.RedactedValue {
			t.Errorf("header %s: got %q, want %q", k, got, reqx.RedactedValue)
		}
	}
	if got := red.Headers.Get("X-Trace-Id"); got != "t-1" {
		t.Errorf("non-sensitive header altered: %q", got)
	}

	if strings.Contains(red.Query, "abc123") {
		t.Errorf("query still contains token: %q", red.Query)
	}
	if !strings.Contains(red.Query, "page=2") {
		t.Errorf("non-sensitive query param lost: %q", red.Query)
	}
	if strings.Contains(red.URL, "abc123") {
		t.Errorf("URL still contains token: %q", red.URL)
	}

	// The original request must be untouched.
	if got := req.Header.Get("Authorization"); got != "Bearer supersecret" {
		t.Errorf("original header mutated: %q", got)
	}
	if got := info.Headers.Get("Authorization"); got != "Bearer supersecret" {
		t.Errorf("source Info mutated: %q", got)
	}
}

func TestRedacted_MalformedQuery(t *testing.T) {
	info := reqx.Info{Query: "%zz=1"}
	if got := info.Redacted().Query; got != reqx.RedactedValue {
		t.Errorf("unparseable query: got %q, want %q", got, reqx.RedactedValue)
	}
}

func TestInfoString(t *testing.T) {
	req := httptest.NewRequest("POST", "http://example.com/x?secret=s3cr3t", nil)
	req.Header.Set("Authorization", "Bearer abc")
	req.Header.Set("Content-Type", "application/json")

	s := reqx.Extract(req).String()

	if strings.Contains(s, "s3cr3t") || strings.Contains(s, "abc") {
		t.Errorf("String leaked a secret: %q", s)
	}
	if !strings.HasPrefix(s, "POST http://example.com/x") {
		t.Errorf("unexpected String output: %q", s)
	}
	if !strings.Contains(s, "type=application/json") {
		t.Errorf("content type missing: %q", s)
	}
}

func TestInfoLogValue(t *testing.T) {
	req := httptest.NewRequest("GET", "http://example.com/x?token=leakme", nil)
	req.Header.Set("Authorization", "Bearer leakme-too")
	req.Header.Set("User-Agent", "test-agent")

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	logger.Info("request", "req", reqx.Extract(req))

	out := buf.String()
	if strings.Contains(out, "leakme") {
		t.Errorf("LogValue leaked a secret: %s", out)
	}
	if !strings.Contains(out, "req.method=GET") {
		t.Errorf("missing method attr: %s", out)
	}
	if !strings.Contains(out, "test-agent") {
		t.Errorf("missing user agent: %s", out)
	}
}

func TestInfoMarshalJSON(t *testing.T) {
	req := httptest.NewRequest("GET", "http://example.com/x?api_key=k1", nil)
	req.Header.Set("Authorization", "Bearer sekrit")
	req.Header.Set("X-Trace-Id", "t-1")

	b, err := json.Marshal(reqx.Extract(req))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if bytes.Contains(b, []byte("sekrit")) || bytes.Contains(b, []byte("k1")) {
		t.Errorf("MarshalJSON leaked a secret: %s", b)
	}

	var out struct {
		Method  string            `json:"method"`
		Headers map[string]string `json:"headers"`
		TLS     bool              `json:"tls"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.Method != "GET" {
		t.Errorf("method: %q", out.Method)
	}
	if out.Headers["Authorization"] != reqx.RedactedValue {
		t.Errorf("authorization not redacted: %q", out.Headers["Authorization"])
	}
	if out.Headers["X-Trace-Id"] != "t-1" {
		t.Errorf("trace id: %q", out.Headers["X-Trace-Id"])
	}
}

func TestInfoZeroValueFormatting(t *testing.T) {
	var info reqx.Info

	if s := info.String(); s != " " && s != "" {
		// Method and URL are both empty; the result is whitespace at worst.
		if strings.TrimSpace(s) != "" {
			t.Errorf("zero Info String: %q", s)
		}
	}
	if _, err := json.Marshal(info); err != nil {
		t.Errorf("zero Info marshal: %v", err)
	}
	if info.Redacted().Headers != nil {
		t.Error("zero Info Redacted should keep nil headers")
	}
}
