package reqx

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// String returns a compact single-line summary of the request.
//
// The output is redacted: it is meant for logs. Read the struct fields directly
// when the raw values are needed.
func (i Info) String() string {
	r := i.Redacted()

	var b strings.Builder
	b.Grow(96)
	b.WriteString(r.Method)
	b.WriteByte(' ')
	b.WriteString(r.URL)

	if r.Protocol != "" {
		b.WriteByte(' ')
		b.WriteString(r.Protocol)
	}
	if r.RemoteAddr != "" {
		b.WriteString(" from=")
		b.WriteString(r.RemoteAddr)
	}
	if r.ContentType != "" {
		b.WriteString(" type=")
		b.WriteString(r.ContentType)
	}
	if r.ContentLength > 0 {
		b.WriteString(" len=")
		b.WriteString(strconv.FormatInt(r.ContentLength, 10))
	}
	if r.TLS {
		b.WriteString(" tls=true")
	}
	return b.String()
}

// LogValue implements slog.LogValuer, so an Info can be passed to a structured
// logger directly:
//
//	slog.Info("request", "req", reqx.Extract(r))
//
// The value is redacted. Headers are omitted entirely: they are usually noise
// in a log line, and even a redacted set can carry unexpected data. Use
// Info.Redacted().Headers explicitly when they are wanted.
func (i Info) LogValue() slog.Value {
	r := i.Redacted()

	attrs := []slog.Attr{
		slog.String("method", r.Method),
		slog.String("url", r.URL),
		slog.String("proto", r.Protocol),
		slog.String("remote_addr", r.RemoteAddr),
		slog.Bool("tls", r.TLS),
	}

	if r.Host != "" {
		attrs = append(attrs, slog.String("host", r.Host))
	}
	if r.UserAgent != "" {
		attrs = append(attrs, slog.String("user_agent", r.UserAgent))
	}
	if r.Referer != "" {
		attrs = append(attrs, slog.String("referer", r.Referer))
	}
	if r.ContentType != "" {
		attrs = append(attrs, slog.String("content_type", r.ContentType))
	}
	if r.ContentLength > 0 {
		attrs = append(attrs, slog.Int64("content_length", r.ContentLength))
	}
	if r.Language != "" {
		attrs = append(attrs, slog.String("language", r.Language))
	}

	return slog.GroupValue(attrs...)
}

// infoJSON mirrors Info for marshalling, with headers flattened to single
// values and stable key names.
type infoJSON struct {
	Method         string            `json:"method"`
	URL            string            `json:"url"`
	Path           string            `json:"path"`
	Query          string            `json:"query,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	Host           string            `json:"host,omitempty"`
	RemoteAddr     string            `json:"remote_addr,omitempty"`
	UserAgent      string            `json:"user_agent,omitempty"`
	Referer        string            `json:"referer,omitempty"`
	ContentType    string            `json:"content_type,omitempty"`
	AcceptLanguage string            `json:"accept_language,omitempty"`
	Language       string            `json:"language,omitempty"`
	ContentLength  int64             `json:"content_length,omitempty"`
	Protocol       string            `json:"protocol,omitempty"`
	TLS            bool              `json:"tls"`
}

// MarshalJSON encodes the Info for audit logs.
//
// Like String and LogValue, the output is redacted; encoding an Info is
// treated as sending it somewhere it will be stored. Repeated headers are
// joined with ", ".
func (i Info) MarshalJSON() ([]byte, error) {
	r := i.Redacted()

	out := infoJSON{
		Method:         r.Method,
		URL:            r.URL,
		Path:           r.Path,
		Query:          r.Query,
		Host:           r.Host,
		RemoteAddr:     r.RemoteAddr,
		UserAgent:      r.UserAgent,
		Referer:        r.Referer,
		ContentType:    r.ContentType,
		AcceptLanguage: r.AcceptLanguage,
		Language:       r.Language,
		ContentLength:  r.ContentLength,
		Protocol:       r.Protocol,
		TLS:            r.TLS,
	}

	if len(r.Headers) > 0 {
		out.Headers = make(map[string]string, len(r.Headers))
		keys := make([]string, 0, len(r.Headers))
		for k := range r.Headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			out.Headers[http.CanonicalHeaderKey(k)] = strings.Join(r.Headers[k], ", ")
		}
	}

	return json.Marshal(out)
}
