// Package client provides a small fluent HTTP client for outgoing requests.
//
// It is kept separate from the reqx root package, which deals exclusively with
// extracting information from incoming server requests. Splitting the two keeps
// names such as Get, Query and Header unambiguous.
//
// The client is an early iteration: retries, middleware, circuit breaking and
// metrics are described in docs/CLIENT.md but not implemented yet.
package client
