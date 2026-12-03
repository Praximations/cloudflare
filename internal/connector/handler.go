package connector

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
)

// forwardedHeaders are kept exactly as the edge sent them. ReverseProxy
// strips them before Rewrite; the edge already set them correctly and the
// connector is not a hop the origin should see.
var forwardedHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"}

// newHandler returns the handler serving tunnel requests: a reverse proxy to
// target that preserves Host and X-Forwarded-* and streams both directions.
func newHandler(target *url.URL, transport http.RoundTripper, log *slog.Logger) http.Handler {
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target) // scheme, host, base path and query of the service
			pr.Out.Host = pr.In.Host
			for _, k := range forwardedHeaders {
				if v, ok := pr.In.Header[k]; ok {
					pr.Out.Header[k] = slices.Clone(v)
				}
			}
		},
		Transport:     transport,
		FlushInterval: -1, // flush every write: streaming responses stay streaming
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			if req.Context().Err() != nil {
				return // the edge cancelled the stream; nobody to answer
			}
			log.Warn("local service request failed", "method", req.Method, "host", req.Host, "error", err.Error())
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, "tunnel connector: local service unreachable\n")
		},
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
}

// decodeReply parses the edge's hello reply.
func decodeReply(line []byte) (reply, error) {
	var rep reply
	if err := json.Unmarshal(line, &rep); err != nil {
		return reply{}, errors.New("malformed hello reply from edge")
	}
	if !rep.OK {
		rep.Error = sanitize(rep.Error, 256)
		if rep.Error == "" {
			rep.Error = "no reason given"
		}
	}
	return rep, nil
}

// sanitize bounds an edge-provided string before it is logged.
func sanitize(s string, max int) string {
	if len(s) > max {
		s = s[:max]
	}
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}
