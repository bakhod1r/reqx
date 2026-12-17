package client

import (
	"net/http"
	"net/url"
)

// Client is an HTTP client wrapper with a fluent API.
// It is goroutine-safe and immutable after initialization.
type Client struct {
	baseURL *url.URL
	http    *http.Client
}

// ClientOption configures a Client.
type ClientOption func(*Client)

// WithBaseURL sets the base URL for the client.
func WithBaseURL(rawURL string) ClientOption {
	return func(c *Client) {
		if u, err := url.Parse(rawURL); err == nil {
			c.baseURL = u
		}
	}
}

// WithHTTPClient sets the underlying http.Client.
func WithHTTPClient(hc *http.Client) ClientOption {
	return func(c *Client) {
		if hc != nil {
			c.http = hc
		}
	}
}

// New creates a new Client with the given options.
func New(opts ...ClientOption) *Client {
	c := &Client{
		http: http.DefaultClient,
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// Get starts a new GET request.
func (c *Client) Get(path string) *Request {
	return c.newRequest(http.MethodGet, path)
}

// Post starts a new POST request.
func (c *Client) Post(path string) *Request {
	return c.newRequest(http.MethodPost, path)
}

// Put starts a new PUT request.
func (c *Client) Put(path string) *Request {
	return c.newRequest(http.MethodPut, path)
}

// Delete starts a new DELETE request.
func (c *Client) Delete(path string) *Request {
	return c.newRequest(http.MethodDelete, path)
}

func (c *Client) newRequest(method, path string) *Request {
	r := &Request{
		client: c,
		method: method,
		path:   path,
		header: make(http.Header),
		query:  make(url.Values),
	}
	return r
}
