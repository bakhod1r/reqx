package reqx

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"sync"
)

// maxClientHello caps how much of the connection preface is retained while
// looking for the ClientHello. A TLS record carries at most 16KB and a
// ClientHello that does not fit in the first record is not one we can read
// anyway, so this is both sufficient and a hard bound on per-connection memory.
const maxClientHello = 16 << 10

// ClientHello is the part of a TLS ClientHello that identifies the client
// implementation. It is what JA3 and JA4 are computed from.
//
// GREASE values (RFC 8701) are removed from every list: they are random by
// design, and leaving them in would make the fingerprint differ between two
// connections from the same client.
type ClientHello struct {
	// Version is the legacy record version. TLS 1.3 clients pin this to 1.2
	// and state the real version in the supported_versions extension, which is
	// what MaxVersion reflects.
	Version    uint16
	MaxVersion uint16

	CipherSuites    []uint16
	Extensions      []uint16
	Curves          []uint16
	PointFormats    []uint8
	SignatureAlgos  []uint16
	ALPN            []string
	ServerName      string
	HasServerName   bool
	SessionResumed  bool
	CompressionAlgs []uint8
}

// errNoClientHello means the recorded bytes did not contain a parseable
// ClientHello: a plaintext connection, or a truncated handshake.
var errNoClientHello = errors.New("reqx: no TLS ClientHello captured")

// captureConn records the beginning of the byte stream so the ClientHello can
// be parsed after the handshake completes. Recording stops as soon as the
// handshake bytes are past, so steady-state traffic is untouched.
type captureConn struct {
	net.Conn

	mu     sync.Mutex
	buf    []byte
	sealed bool

	parseOnce sync.Once
	hello     *ClientHello
	parseErr  error
}

func (c *captureConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n <= 0 {
		return n, err
	}

	c.mu.Lock()
	if !c.sealed {
		remaining := maxClientHello - len(c.buf)
		if remaining > 0 {
			c.buf = append(c.buf, b[:min(n, remaining)]...)
		}
		// One record is all a ClientHello may occupy here; once we hold a full
		// record there is nothing further to learn.
		if len(c.buf) >= maxClientHello || recordComplete(c.buf) {
			c.sealed = true
		}
	}
	c.mu.Unlock()

	return n, err
}

func recordComplete(buf []byte) bool {
	if len(buf) < 5 {
		return false
	}
	return len(buf) >= 5+int(binary.BigEndian.Uint16(buf[3:5]))
}

func (c *captureConn) clientHello() (*ClientHello, error) {
	c.parseOnce.Do(func() {
		c.mu.Lock()
		buf := c.buf
		c.mu.Unlock()
		c.hello, c.parseErr = parseClientHello(buf)
	})
	return c.hello, c.parseErr
}

// CaptureListener wraps a listener so that the TLS ClientHello of every
// connection is recorded and made available through Fingerprint.
//
// Wrap the raw listener, before TLS: the point is to see the handshake bytes.
// The server must also set ConnContext, which is what carries the connection
// through to the handler.
//
//	ln, _ := net.Listen("tcp", ":443")
//	srv := &http.Server{Handler: h, ConnContext: reqx.ConnContext}
//	srv.ServeTLS(reqx.CaptureListener(ln), certFile, keyFile)
//
// Capturing costs one copy of the first record per connection and nothing
// afterwards. It is transparent: a plaintext connection simply yields no
// fingerprint.
func CaptureListener(l net.Listener) net.Listener {
	return &captureListener{Listener: l}
}

type captureListener struct {
	net.Listener
}

func (l *captureListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &captureConn{Conn: c}, nil
}

type connKey struct{}

// ConnContext is meant to be assigned to http.Server.ConnContext. It carries
// the captured connection into the request context so handlers can reach the
// ClientHello.
//
// It is a no-op for connections that did not come from a CaptureListener.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	// ServeTLS hands over the *tls.Conn; the recording conn is underneath it.
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	cc, ok := c.(*captureConn)
	if !ok {
		return ctx
	}
	return context.WithValue(ctx, connKey{}, cc)
}

// Hello returns the captured ClientHello for a request, or nil when the
// connection was not captured or carried no TLS handshake.
func Hello(r *http.Request) *ClientHello {
	if r == nil {
		return nil
	}
	cc, ok := r.Context().Value(connKey{}).(*captureConn)
	if !ok {
		return nil
	}
	hello, err := cc.clientHello()
	if err != nil {
		return nil
	}
	return hello
}

// isGREASE reports whether v is one of the reserved GREASE values from RFC 8701,
// which are the 16 values of the form 0xNaNa.
func isGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a && byte(v>>8) == byte(v)
}

// parseClientHello decodes a TLS ClientHello from the start of a connection.
//
// It is deliberately strict and allocation-light: every length is checked
// against the remaining input, and a malformed message yields an error rather
// than a partially filled struct. The input is attacker-controlled.
func parseClientHello(buf []byte) (*ClientHello, error) {
	// TLS record: type(1) version(2) length(2)
	if len(buf) < 5 || buf[0] != 0x16 {
		return nil, errNoClientHello
	}
	recLen := int(binary.BigEndian.Uint16(buf[3:5]))
	if recLen == 0 || len(buf) < 5+recLen {
		return nil, errNoClientHello
	}
	body := buf[5 : 5+recLen]

	// Handshake: type(1) length(3)
	if len(body) < 4 || body[0] != 0x01 {
		return nil, errNoClientHello
	}
	hsLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	if len(body) < 4+hsLen {
		return nil, errNoClientHello
	}
	s := cursor{b: body[4 : 4+hsLen]}

	h := &ClientHello{}

	version, ok := s.uint16()
	if !ok {
		return nil, errNoClientHello
	}
	h.Version = version
	h.MaxVersion = version

	if !s.skip(32) { // random
		return nil, errNoClientHello
	}

	sessionID, ok := s.vector8()
	if !ok {
		return nil, errNoClientHello
	}
	h.SessionResumed = len(sessionID) > 0

	ciphers, ok := s.vector16()
	if !ok {
		return nil, errNoClientHello
	}
	h.CipherSuites = filterGREASE(readUint16s(ciphers))

	compression, ok := s.vector8()
	if !ok {
		return nil, errNoClientHello
	}
	h.CompressionAlgs = append([]uint8(nil), compression...)

	// Extensions are optional in the wire format; SSLv3-era clients omit them.
	extBytes, ok := s.vector16()
	if !ok {
		return h, nil
	}
	if err := parseExtensions(h, extBytes); err != nil {
		return nil, err
	}
	return h, nil
}

func parseExtensions(h *ClientHello, b []byte) error {
	s := cursor{b: b}
	for s.remaining() > 0 {
		extType, ok := s.uint16()
		if !ok {
			return errNoClientHello
		}
		data, ok := s.vector16()
		if !ok {
			return errNoClientHello
		}
		if isGREASE(extType) {
			continue
		}
		h.Extensions = append(h.Extensions, extType)

		switch extType {
		case 0x0000: // server_name
			h.HasServerName = true
			h.ServerName = parseSNI(data)
		case 0x000a: // supported_groups
			inner := cursor{b: data}
			if v, ok := inner.vector16(); ok {
				h.Curves = filterGREASE(readUint16s(v))
			}
		case 0x000b: // ec_point_formats
			inner := cursor{b: data}
			if v, ok := inner.vector8(); ok {
				h.PointFormats = append([]uint8(nil), v...)
			}
		case 0x000d: // signature_algorithms
			inner := cursor{b: data}
			if v, ok := inner.vector16(); ok {
				h.SignatureAlgos = filterGREASE(readUint16s(v))
			}
		case 0x0010: // application_layer_protocol_negotiation
			h.ALPN = parseALPN(data)
		case 0x002b: // supported_versions
			inner := cursor{b: data}
			if v, ok := inner.vector8(); ok {
				for _, ver := range filterGREASE(readUint16s(v)) {
					if ver > h.MaxVersion {
						h.MaxVersion = ver
					}
				}
			}
		}
	}
	return nil
}

func parseSNI(b []byte) string {
	s := cursor{b: b}
	list, ok := s.vector16()
	if !ok {
		return ""
	}
	inner := cursor{b: list}
	nameType, ok := inner.uint8()
	if !ok || nameType != 0 {
		return ""
	}
	name, ok := inner.vector16()
	if !ok {
		return ""
	}
	return string(name)
}

func parseALPN(b []byte) []string {
	s := cursor{b: b}
	list, ok := s.vector16()
	if !ok {
		return nil
	}
	var out []string
	inner := cursor{b: list}
	for inner.remaining() > 0 {
		proto, ok := inner.vector8()
		if !ok {
			return out
		}
		out = append(out, string(proto))
	}
	return out
}

func readUint16s(b []byte) []uint16 {
	out := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		out = append(out, binary.BigEndian.Uint16(b[i:i+2]))
	}
	return out
}

func filterGREASE(in []uint16) []uint16 {
	out := in[:0]
	for _, v := range in {
		if !isGREASE(v) {
			out = append(out, v)
		}
	}
	return out
}

// cursor is a bounds-checked reader over a byte slice. Every method reports
// success rather than panicking, because the input is untrusted.
type cursor struct {
	b []byte
	i int
}

func (c *cursor) remaining() int { return len(c.b) - c.i }

func (c *cursor) skip(n int) bool {
	if c.remaining() < n {
		return false
	}
	c.i += n
	return true
}

func (c *cursor) uint8() (uint8, bool) {
	if c.remaining() < 1 {
		return 0, false
	}
	v := c.b[c.i]
	c.i++
	return v, true
}

func (c *cursor) uint16() (uint16, bool) {
	if c.remaining() < 2 {
		return 0, false
	}
	v := binary.BigEndian.Uint16(c.b[c.i:])
	c.i += 2
	return v, true
}

// vector8 reads a length-prefixed byte vector with a one-byte length.
func (c *cursor) vector8() ([]byte, bool) {
	n, ok := c.uint8()
	if !ok || c.remaining() < int(n) {
		return nil, false
	}
	v := c.b[c.i : c.i+int(n)]
	c.i += int(n)
	return v, true
}

// vector16 reads a length-prefixed byte vector with a two-byte length.
func (c *cursor) vector16() ([]byte, bool) {
	n, ok := c.uint16()
	if !ok || c.remaining() < int(n) {
		return nil, false
	}
	v := c.b[c.i : c.i+int(n)]
	c.i += int(n)
	return v, true
}
