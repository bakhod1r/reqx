package reqx

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// TLSFingerprint identifies a TLS client implementation from its ClientHello.
//
// It answers a different question from the User-Agent: the User-Agent is what
// the client claims to be, the fingerprint is what its TLS stack actually is.
// A tool sending Chrome's User-Agent still negotiates TLS like the library it
// was built on, so a mismatch between the two is a strong spoofing signal.
//
// A fingerprint identifies an implementation, not a person: every Chrome of the
// same build on the same platform shares one. Treat it as a coarse class, not
// as an identifier, and never as an authentication factor.
type TLSFingerprint struct {
	// JA3 is the legacy MD5-based fingerprint, still what most threat-intel
	// feeds are keyed by.
	JA3    string
	JA3Raw string

	// JA4 is the current format: readable prefix, stable across the field
	// reordering that TLS 1.3 clients randomise.
	JA4 string

	// Hello is the parsed ClientHello the fingerprints were derived from.
	Hello *ClientHello
}

// Fingerprint returns the TLS fingerprint for a request.
//
// It returns nil unless the server was set up with CaptureListener and
// ConnContext and the connection actually carried a TLS handshake.
func Fingerprint(r *http.Request) *TLSFingerprint {
	hello := Hello(r)
	if hello == nil {
		return nil
	}
	return FingerprintHello(hello)
}

// FingerprintHello computes the fingerprints for an already-parsed ClientHello.
func FingerprintHello(h *ClientHello) *TLSFingerprint {
	if h == nil {
		return nil
	}
	raw := ja3String(h)
	sum := md5.Sum([]byte(raw))
	return &TLSFingerprint{
		JA3:    hex.EncodeToString(sum[:]),
		JA3Raw: raw,
		JA4:    ja4String(h),
		Hello:  h,
	}
}

// String returns the JA4 fingerprint, the more useful of the two for humans.
func (f *TLSFingerprint) String() string {
	if f == nil {
		return ""
	}
	return f.JA4
}

// ja3String builds the classic JA3 input:
//
//	version,ciphers,extensions,curves,pointFormats
//
// with "-" between values in each list. GREASE values have already been removed
// by the parser, which is what JA3 requires.
func ja3String(h *ClientHello) string {
	var b strings.Builder
	b.WriteString(strconv.Itoa(int(h.Version)))
	b.WriteByte(',')
	writeJoinedUint16(&b, h.CipherSuites)
	b.WriteByte(',')
	writeJoinedUint16(&b, h.Extensions)
	b.WriteByte(',')
	writeJoinedUint16(&b, h.Curves)
	b.WriteByte(',')
	for i, v := range h.PointFormats {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(strconv.Itoa(int(v)))
	}
	return b.String()
}

func writeJoinedUint16(b *strings.Builder, vs []uint16) {
	for i, v := range vs {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(strconv.Itoa(int(v)))
	}
}

// ja4String builds the JA4 TLS fingerprint: "a_b_c".
//
//	a: transport, version, SNI presence, cipher count, extension count, ALPN
//	b: truncated SHA-256 of the sorted cipher list
//	c: truncated SHA-256 of the sorted extension list and the signature algorithms
//
// Sorting is what makes JA4 resilient: TLS 1.3 clients are free to shuffle
// their extension order between connections, and an order-sensitive hash such
// as JA3 changes with every shuffle.
func ja4String(h *ClientHello) string {
	var a strings.Builder
	a.WriteByte('t') // TCP; QUIC would be 'q'
	a.WriteString(ja4Version(h.MaxVersion))
	if h.HasServerName {
		a.WriteByte('d') // domain
	} else {
		a.WriteByte('i') // IP
	}
	a.WriteString(ja4Count(len(h.CipherSuites)))
	a.WriteString(ja4Count(len(h.Extensions)))
	a.WriteString(ja4ALPN(h.ALPN))

	ciphers := slices.Clone(h.CipherSuites)
	slices.Sort(ciphers)

	// SNI and ALPN are excluded from the extension hash: their presence is
	// already encoded in the prefix, and their values are per-request rather
	// than per-client.
	exts := make([]uint16, 0, len(h.Extensions))
	for _, e := range h.Extensions {
		if e == 0x0000 || e == 0x0010 {
			continue
		}
		exts = append(exts, e)
	}
	slices.Sort(exts)

	var c strings.Builder
	c.WriteString(hexJoin(exts))
	if len(h.SignatureAlgos) > 0 {
		c.WriteByte('_')
		// Signature algorithms keep their original order: unlike extensions,
		// the order expresses preference and is stable per implementation.
		c.WriteString(hexJoin(h.SignatureAlgos))
	}

	return a.String() + "_" + truncSHA256(hexJoin(ciphers)) + "_" + truncSHA256(c.String())
}

func ja4Version(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	default:
		return "00"
	}
}

// ja4Count renders a count as exactly two digits, saturating at 99 as the
// format requires.
func ja4Count(n int) string {
	if n > 99 {
		n = 99
	}
	if n < 10 {
		return "0" + strconv.Itoa(n)
	}
	return strconv.Itoa(n)
}

// ja4ALPN encodes the first ALPN value as its first and last byte: "h2" stays
// "h2", "http/1.1" becomes "h1". No ALPN is "00".
func ja4ALPN(alpn []string) string {
	if len(alpn) == 0 || alpn[0] == "" {
		return "00"
	}
	first := alpn[0]
	return string([]byte{first[0], first[len(first)-1]})
}

func hexJoin(vs []uint16) string {
	if len(vs) == 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(len(vs) * 5)
	const digits = "0123456789abcdef"
	for i, v := range vs {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte(digits[v>>12&0xf])
		b.WriteByte(digits[v>>8&0xf])
		b.WriteByte(digits[v>>4&0xf])
		b.WriteByte(digits[v&0xf])
	}
	return b.String()
}

// truncSHA256 returns the first 12 hex characters of the SHA-256 of s, which is
// what JA4 uses. An empty input hashes to all zeroes by convention, so that an
// absent list is visibly absent rather than hashed noise.
func truncSHA256(s string) string {
	if s == "" {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}
