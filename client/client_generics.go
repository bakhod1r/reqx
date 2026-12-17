package client

import (
	"context"
)

// ReqOption configures a Request.
type ReqOption func(*Request)

// Get is a generic helper that performs a GET request and unmarshals the JSON response into T.
func Get[T any](ctx context.Context, c *Client, path string, opts ...ReqOption) (T, error) {
	req := c.Get(path)
	for _, opt := range opts {
		opt(req)
	}
	return Do[T](ctx, req)
}

// Do is a generic helper that executes a Request and unmarshals the JSON response into T.
func Do[T any](ctx context.Context, r *Request) (T, error) {
	var zero T
	resp, err := r.Do(ctx)
	if err != nil {
		return zero, err
	}
	var out T
	if err := resp.JSON(&out); err != nil {
		return zero, err
	}
	return out, nil
}
