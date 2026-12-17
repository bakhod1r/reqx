package reqx

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
)

// RequestID extracts the request ID from X-Request-ID or X-Correlation-ID headers.
// If neither is present or r is nil, it returns an empty string.
func RequestID(r *http.Request) string {
	if r == nil {
		return ""
	}
	id := r.Header.Get("X-Request-ID")
	if id != "" {
		return id
	}
	return r.Header.Get("X-Correlation-ID")
}

// GenerateRequestID generates a random 16-byte hex string (32 characters)
// suitable for use as a Request ID. It uses crypto/rand.
//
// It panics if the system entropy source fails. Returning a placeholder instead
// would hand every request the same ID, silently breaking tracing, log
// correlation and any idempotency scheme built on top of it. Note that since
// Go 1.24 crypto/rand.Read never returns an error; it crashes the program
// itself if the source is unavailable.
func GenerateRequestID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("reqx: crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}
