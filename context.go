package reqx

import (
	"context"
	"net/http"
	"net/netip"
	"sync"

	"github.com/bakhod1r/uax"
)

type ctxKey struct{}

// Parsed holds the derived view of one request. Every field is computed at most
// once, on first use, and shared by everything downstream of the middleware.
//
// This is what makes the expensive helpers affordable: UA parsing costs a few
// microseconds and TLS fingerprinting parses the raw ClientHello, so paying for
// them per call site would be wasteful. A *Parsed pays once per request.
//
// A *Parsed is safe for concurrent use.
type Parsed struct {
	req  *http.Request
	opts options

	infoOnce sync.Once
	info     Info

	uaOnce sync.Once
	ua     *uax.Client

	ipOnce sync.Once
	ip     string

	fpOnce sync.Once
	fp     *TLSFingerprint

	idOnce sync.Once
	id     string
}

type options struct {
	trustedProxies []netip.Prefix
	generateID     bool
}

// Option configures the middleware.
type Option func(*options)

// WithTrustedProxies makes ClientIP use ClientIPTrusted with the given
// prefixes. Without it, forwarding headers are trusted blindly, which is only
// safe when nothing between the client and the server can set them.
func WithTrustedProxies(prefixes ...netip.Prefix) Option {
	return func(o *options) { o.trustedProxies = prefixes }
}

// WithGeneratedRequestID makes RequestID mint a new ID when the request carries
// none, instead of returning an empty string.
func WithGeneratedRequestID() Option {
	return func(o *options) { o.generateID = true }
}

// Middleware attaches a *Parsed to the request context.
//
// It does no parsing itself: handlers that never ask for the User-Agent never
// pay for parsing it.
//
//	mux.Handle("/", reqx.Middleware()(handler))
func Middleware(opts ...Option) func(http.Handler) http.Handler {
	var o options
	for _, opt := range opts {
		opt(&o)
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := &Parsed{opts: o}
			r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, p))
			// Point at the request the handler actually receives, so
			// Parsed.Request() and the handler's r are the same object.
			p.req = r
			next.ServeHTTP(w, r)
		})
	}
}

// FromContext returns the *Parsed attached by Middleware, or nil if the
// middleware is not installed.
func FromContext(ctx context.Context) *Parsed {
	p, _ := ctx.Value(ctxKey{}).(*Parsed)
	return p
}

// From returns the *Parsed for a request, creating a standalone one if the
// middleware is not installed. The result is always usable; it just loses the
// per-request caching when there is no middleware to hang it on.
func From(r *http.Request) *Parsed {
	if r == nil {
		return &Parsed{}
	}
	if p := FromContext(r.Context()); p != nil {
		return p
	}
	return &Parsed{req: r}
}

// Request returns the underlying request.
func (p *Parsed) Request() *http.Request {
	if p == nil {
		return nil
	}
	return p.req
}

// Info returns the extracted request information.
func (p *Parsed) Info() Info {
	if p == nil {
		return Info{}
	}
	p.infoOnce.Do(func() { p.info = Extract(p.req) })
	return p.info
}

// UA returns the parsed User-Agent and Client Hints. It is nil only when the
// underlying request is nil.
func (p *Parsed) UA() *uax.Client {
	if p == nil {
		return nil
	}
	p.uaOnce.Do(func() { p.ua = UA(p.req) })
	return p.ua
}

// ClientIP returns the client address, honouring the trusted-proxy
// configuration given to the middleware.
func (p *Parsed) ClientIP() string {
	if p == nil {
		return ""
	}
	p.ipOnce.Do(func() {
		if len(p.opts.trustedProxies) > 0 {
			p.ip = ClientIPTrusted(p.req, p.opts.trustedProxies)
			return
		}
		p.ip = ClientIP(p.req)
	})
	return p.ip
}

// Fingerprint returns the TLS fingerprint of the connection, or nil when the
// ClientHello was not captured — a plaintext connection, or a server that does
// not use CaptureListener.
func (p *Parsed) Fingerprint() *TLSFingerprint {
	if p == nil {
		return nil
	}
	p.fpOnce.Do(func() { p.fp = Fingerprint(p.req) })
	return p.fp
}

// RequestID returns the inbound request ID, generating one if the middleware
// was configured with WithGeneratedRequestID.
func (p *Parsed) RequestID() string {
	if p == nil {
		return ""
	}
	p.idOnce.Do(func() {
		p.id = RequestID(p.req)
		if p.id == "" && p.opts.generateID {
			p.id = GenerateRequestID()
		}
	})
	return p.id
}

// IsBot reports whether the User-Agent identifies a known crawler.
func (p *Parsed) IsBot() bool {
	c := p.UA()
	return c != nil && c.IsBot()
}

// IsMobile reports whether the client is a phone.
func (p *Parsed) IsMobile() bool {
	c := p.UA()
	return c != nil && c.IsMobile()
}
