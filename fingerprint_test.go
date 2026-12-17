package reqx_test

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bakhod1r/reqx"
)

// captureServer starts a TLS test server wired for ClientHello capture and
// returns it along with the client configured to trust it.
func captureServer(t *testing.T, h http.HandlerFunc) (*httptest.Server, *http.Client) {
	t.Helper()

	srv := httptest.NewUnstartedServer(h)
	srv.Listener = reqx.CaptureListener(srv.Listener)
	srv.Config.ConnContext = reqx.ConnContext
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return srv, srv.Client()
}

func TestFingerprint_EndToEnd(t *testing.T) {
	var got *reqx.TLSFingerprint

	srv, client := captureServer(t, func(w http.ResponseWriter, r *http.Request) {
		got = reqx.Fingerprint(r)
		w.WriteHeader(http.StatusOK)
	})

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	resp.Body.Close()

	if got == nil {
		t.Fatal("no fingerprint captured")
	}

	if len(got.JA3) != 32 {
		t.Errorf("JA3 should be an md5 hex digest, got %q", got.JA3)
	}
	if got.JA3Raw == "" || strings.Count(got.JA3Raw, ",") != 4 {
		t.Errorf("JA3Raw malformed: %q", got.JA3Raw)
	}

	// JA4 is "a_b_c" with a 10-character prefix and two 12-character hashes.
	parts := strings.Split(got.JA4, "_")
	if len(parts) != 3 {
		t.Fatalf("JA4 should have three parts, got %q", got.JA4)
	}
	if len(parts[0]) != 10 {
		t.Errorf("JA4 prefix should be 10 chars, got %q", parts[0])
	}
	if len(parts[1]) != 12 || len(parts[2]) != 12 {
		t.Errorf("JA4 hashes should be 12 chars, got %q and %q", parts[1], parts[2])
	}
	if !strings.HasPrefix(got.JA4, "t13") {
		t.Errorf("Go client should negotiate TLS 1.3, got %q", got.JA4)
	}

	h := got.Hello
	if h == nil {
		t.Fatal("Hello missing")
	}
	if len(h.CipherSuites) == 0 {
		t.Error("no cipher suites parsed")
	}
	if len(h.Extensions) == 0 {
		t.Error("no extensions parsed")
	}
	// httptest dials an IP literal, so Go sends no SNI; JA4 must say "i".
	if h.HasServerName {
		t.Errorf("no SNI expected for an IP dial, got %q", h.ServerName)
	}
	if got.JA4[3] != 'i' {
		t.Errorf("JA4 should mark the absent SNI with 'i': %q", got.JA4)
	}
	if got.String() != got.JA4 {
		t.Error("String should return JA4")
	}
}

func TestFingerprint_StableAcrossConnections(t *testing.T) {
	var seen []string

	srv, client := captureServer(t, func(w http.ResponseWriter, r *http.Request) {
		if fp := reqx.Fingerprint(r); fp != nil {
			seen = append(seen, fp.JA4)
		}
	})

	// Force separate connections so each one performs its own handshake.
	client.Transport.(*http.Transport).DisableKeepAlives = true

	for range 3 {
		resp, err := client.Get(srv.URL)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		resp.Body.Close()
	}

	if len(seen) != 3 {
		t.Fatalf("expected 3 fingerprints, got %d", len(seen))
	}
	for _, ja4 := range seen[1:] {
		if ja4 != seen[0] {
			t.Errorf("JA4 unstable across connections: %q vs %q", seen[0], ja4)
		}
	}
}

func TestFingerprint_DiffersBetweenClients(t *testing.T) {
	var seen []string

	srv, client := captureServer(t, func(w http.ResponseWriter, r *http.Request) {
		if fp := reqx.Fingerprint(r); fp != nil {
			seen = append(seen, fp.JA4)
		}
	})

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("default client: %v", err)
	}
	resp.Body.Close()

	// A client pinned to TLS 1.2 with a restricted cipher list is a different
	// implementation profile, and must not collide with the default one.
	base := client.Transport.(*http.Transport).Clone()
	base.TLSClientConfig = &tls.Config{
		RootCAs:      base.TLSClientConfig.RootCAs,
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	}
	pinned := &http.Client{Transport: base}

	resp, err = pinned.Get(srv.URL)
	if err != nil {
		t.Fatalf("pinned client: %v", err)
	}
	resp.Body.Close()

	if len(seen) != 2 {
		t.Fatalf("expected 2 fingerprints, got %d", len(seen))
	}
	if seen[0] == seen[1] {
		t.Errorf("different TLS profiles produced the same JA4: %q", seen[0])
	}
	if !strings.HasPrefix(seen[1], "t12") {
		t.Errorf("pinned client should report TLS 1.2, got %q", seen[1])
	}
}

func TestFingerprint_AbsentWithoutCapture(t *testing.T) {
	// Plain HTTP, no capture listener.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fp := reqx.Fingerprint(r); fp != nil {
			t.Errorf("unexpected fingerprint on a plaintext connection: %v", fp)
		}
		if h := reqx.Hello(r); h != nil {
			t.Errorf("unexpected ClientHello: %v", h)
		}
	}))
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	resp.Body.Close()

	if reqx.Fingerprint(nil) != nil {
		t.Error("Fingerprint(nil) should be nil")
	}
	if reqx.FingerprintHello(nil) != nil {
		t.Error("FingerprintHello(nil) should be nil")
	}
	var nilFP *reqx.TLSFingerprint
	if nilFP.String() != "" {
		t.Error("nil fingerprint String should be empty")
	}
}

func TestCaptureListener_PassesThroughGarbage(t *testing.T) {
	// A connection that is not TLS at all must not break the listener or the
	// parser: it simply yields no ClientHello.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	wrapped := reqx.CaptureListener(ln)
	defer wrapped.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := wrapped.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 16)
		n, _ := c.Read(buf)
		if string(buf[:n]) != "hello, not tls" {
			t.Errorf("payload corrupted: %q", buf[:n])
		}
	}()

	c, err := net.Dial("tcp", wrapped.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if _, err := c.Write([]byte("hello, not tls")); err != nil {
		t.Fatalf("write: %v", err)
	}
	c.Close()
	<-done
}

func TestFingerprint_SNIPresence(t *testing.T) {
	var got *reqx.TLSFingerprint

	srv, client := captureServer(t, func(w http.ResponseWriter, r *http.Request) {
		got = reqx.Fingerprint(r)
	})

	// Dial by name so the client sends SNI. The httptest certificate covers
	// example.com, so verification still succeeds.
	tr := client.Transport.(*http.Transport)
	tr.TLSClientConfig.ServerName = "example.com"

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	resp.Body.Close()

	if got == nil {
		t.Fatal("no fingerprint captured")
	}
	if !got.Hello.HasServerName || got.Hello.ServerName != "example.com" {
		t.Errorf("SNI not parsed: %+v", got.Hello)
	}
	if got.JA4[3] != 'd' {
		t.Errorf("JA4 should mark SNI with 'd': %q", got.JA4)
	}
}
