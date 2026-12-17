package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Request is a fluent builder for HTTP requests.
// It is created per-call and should not be reused.
type Request struct {
	client *Client
	method string
	path   string
	header http.Header
	query  url.Values
	body   io.Reader
	err    error
}

// Query adds a query parameter.
func (r *Request) Query(k, v string) *Request {
	r.query.Add(k, v)
	return r
}

// Header adds a header.
func (r *Request) Header(k, v string) *Request {
	r.header.Add(k, v)
	return r
}

// JSON serializes the given body as JSON.
func (r *Request) JSON(body any) *Request {
	b, err := json.Marshal(body)
	if err != nil {
		r.err = err
		return r
	}
	r.body = bytes.NewReader(b)
	r.header.Set("Content-Type", "application/json")
	return r
}

// ErrPathEscapesBase is returned when a request path resolves outside the
// client's base URL, for example via ".." segments or an absolute URL.
var ErrPathEscapesBase = errors.New("reqx: request path escapes base URL")

// checkWithinBase verifies that the joined URL still points at the same origin
// and stays under the base URL's path prefix.
func checkWithinBase(base *url.URL, joined string) error {
	ju, err := url.Parse(joined)
	if err != nil {
		return err
	}
	if ju.Scheme != base.Scheme || ju.Host != base.Host {
		return ErrPathEscapesBase
	}

	basePath := base.EscapedPath()
	if basePath == "" {
		basePath = "/"
	}
	if !strings.HasSuffix(basePath, "/") {
		basePath += "/"
	}

	// JoinPath resolves literal ".." segments but leaves percent-encoded ones
	// ("%2e%2e%2f") intact, and many servers normalise those after routing.
	// Reject them rather than relying on the peer to be strict.
	for _, seg := range strings.Split(ju.Path, "/") {
		if seg == ".." {
			return ErrPathEscapesBase
		}
	}

	got := ju.EscapedPath()
	if !strings.HasSuffix(got, "/") {
		got += "/"
	}
	if !strings.HasPrefix(got, basePath) {
		return ErrPathEscapesBase
	}
	return nil
}

// Do executes the request and returns a Response wrapper.
func (r *Request) Do(ctx context.Context) (*Response, error) {
	if r.err != nil {
		return nil, r.err
	}

	u := r.path
	if r.client.baseURL != nil {
		// url.JoinPath resolves "." and ".." segments, which means a path built
		// from untrusted input could otherwise climb above the base URL.
		joined, err := url.JoinPath(r.client.baseURL.String(), r.path)
		if err != nil {
			r.err = err
			return nil, err
		}
		if err := checkWithinBase(r.client.baseURL, joined); err != nil {
			r.err = err
			return nil, err
		}
		u = joined
	}

	reqURL, err := url.Parse(u)
	if err != nil {
		return nil, err
	}

	if len(r.query) > 0 {
		q := reqURL.Query()
		for k, vs := range r.query {
			for _, v := range vs {
				q.Add(k, v)
			}
		}
		reqURL.RawQuery = q.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, r.method, reqURL.String(), r.body)
	if err != nil {
		return nil, err
	}

	for k, vs := range r.header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}

	resp, err := r.client.http.Do(req)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode >= 400 {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		return nil, HTTPError{
			Status: resp.StatusCode,
			Body:   b,
			Method: r.method,
			URL:    req.URL.String(),
		}
	}

	return &Response{
		raw: resp,
	}, nil
}
