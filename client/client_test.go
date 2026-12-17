package client_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bakhod1r/reqx/client"
)

type TestData struct {
	Message string `json:"message"`
}

func TestClient_Get(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/test" {
			t.Errorf("expected path /test, got %s", r.URL.Path)
		}
		if r.URL.Query().Get("q") != "1" {
			t.Errorf("expected query q=1, got %s", r.URL.Query().Get("q"))
		}
		if r.Header.Get("X-Custom") != "foo" {
			t.Errorf("expected header X-Custom=foo, got %s", r.Header.Get("X-Custom"))
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"message": "success"}`))
	}))
	defer srv.Close()

	c := client.New(client.WithBaseURL(srv.URL))

	resp, err := c.Get("/test").
		Query("q", "1").
		Header("X-Custom", "foo").
		Do(context.Background())

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer resp.Close()

	if resp.Status() != http.StatusOK {
		t.Errorf("expected status 200, got %d", resp.Status())
	}

	var data TestData
	if err := resp.JSON(&data); err != nil {
		t.Fatalf("failed to decode json: %v", err)
	}

	if data.Message != "success" {
		t.Errorf("expected message 'success', got %s", data.Message)
	}
}

func TestClient_ErrorHandling(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte("bad request"))
	}))
	defer srv.Close()

	c := client.New(client.WithBaseURL(srv.URL))

	resp, err := c.Get("/error").Do(context.Background())
	if err == nil {
		t.Fatal("expected error, got nil")
	}

	if resp != nil {
		t.Error("expected nil response on error")
	}

	httpErr, ok := err.(client.HTTPError)
	if !ok {
		t.Fatalf("expected HTTPError, got %T", err)
	}

	if httpErr.Status != http.StatusBadRequest {
		t.Errorf("expected status 400, got %d", httpErr.Status)
	}
	if string(httpErr.Body) != "bad request" {
		t.Errorf("expected body 'bad request', got %s", httpErr.Body)
	}
}

func TestClient_Generics(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("expected GET, got %s", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(TestData{Message: "generic ok"})
	}))
	defer srv.Close()

	c := client.New(client.WithBaseURL(srv.URL))

	data, err := client.Get[TestData](context.Background(), c, "/generic", func(r *client.Request) {
		r.Header("X-Generic", "true")
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if data.Message != "generic ok" {
		t.Errorf("expected 'generic ok', got %s", data.Message)
	}
}

func TestClient_Timeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := client.New(client.WithBaseURL(srv.URL))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()

	_, err := c.Get("/timeout").Do(ctx)
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
}

func TestClient_PathEscapesBase(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := client.New(client.WithBaseURL(srv.URL + "/api/v1"))

	for _, path := range []string{"../../admin", "..%2f..%2fadmin", "%2e%2e%2fadmin"} {
		if _, err := c.Get(path).Do(context.Background()); !errors.Is(err, client.ErrPathEscapesBase) {
			t.Errorf("path %q: got err %v, want ErrPathEscapesBase", path, err)
		}
	}

	// A path that resolves back inside the base is fine.
	for _, path := range []string{"/users", "/api/v1/../v1/users"} {
		if _, err := c.Get(path).Do(context.Background()); err != nil {
			t.Errorf("in-base path %q rejected: %v", path, err)
		}
	}

	if _, err := c.Get("/users").Do(context.Background()); err != nil {
		t.Errorf("in-base path rejected: %v", err)
	}
}
