package client

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// maxBodyBytes caps how much of a response body is read into memory.
const maxBodyBytes = 10 << 20 // 10MB

// maxErrorBodyBytes caps how much of an error response is captured in an
// HTTPError. Errors are frequently logged in full, so this is far smaller than
// maxBodyBytes.
const maxErrorBodyBytes = 64 << 10 // 64KB

// HTTPError is returned when a non-2xx status code is received.
//
// Body holds at most maxErrorBodyBytes of the response and may therefore be
// truncated. It is raw server output: treat it as untrusted and do not log it
// verbatim if the endpoint can echo back credentials or personal data.
type HTTPError struct {
	Status int
	Body   []byte
	Method string
	URL    string
}

func (e HTTPError) Error() string {
	return fmt.Sprintf("reqx: %s %s failed with status %d", e.Method, e.URL, e.Status)
}

// Response wraps an http.Response to provide safe body reading.
//
// The caller owns the underlying connection until the body is consumed: JSON
// and Bytes both close it, but any other use — including calling only Status —
// must be paired with Close, otherwise the connection is never returned to the
// pool.
type Response struct {
	raw *http.Response
}

// JSON decodes the JSON body into v and closes the response body.
// At most maxBodyBytes are read.
func (r *Response) JSON(v any) error {
	defer r.Close()
	lr := io.LimitReader(r.raw.Body, maxBodyBytes)
	return json.NewDecoder(lr).Decode(v)
}

// Bytes reads the response body and closes it.
// At most maxBodyBytes are returned.
func (r *Response) Bytes() ([]byte, error) {
	defer r.Close()
	return io.ReadAll(io.LimitReader(r.raw.Body, maxBodyBytes))
}

// Status returns the HTTP status code.
// It does not consume the body; the caller must still call Close.
func (r *Response) Status() int {
	return r.raw.StatusCode
}

// Header returns the response headers.
// It does not consume the body; the caller must still call Close.
func (r *Response) Header() http.Header {
	return r.raw.Header
}

// Close drains and closes the underlying response body so the connection can be
// reused. It is safe to call more than once.
func (r *Response) Close() error {
	if r == nil || r.raw == nil || r.raw.Body == nil {
		return nil
	}
	// Draining lets net/http reuse the connection; the cap stops a large
	// unread body from being pulled down needlessly.
	_, _ = io.Copy(io.Discard, io.LimitReader(r.raw.Body, maxBodyBytes))
	return r.raw.Body.Close()
}
