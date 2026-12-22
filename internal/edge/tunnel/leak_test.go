package tunnel

import (
	"context"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestLeakCheckSeesNetHTTP: the leak check of TestMain catches a leaked
// HTTP/2 connection, which runs in net/http's internal package.
func TestLeakCheckSeesNetHTTP(t *testing.T) {
	const marker = "net/http/internal/http2."
	var others []string
	for _, m := range leakMarkers {
		if m != marker {
			others = append(others, m)
		}
	}
	reported := func() bool { // on the strength of the marker alone
		for _, s := range strings.Split(leakedStacks(), "\n\n") {
			if strings.Contains(s, marker) && !slices.ContainsFunc(others, func(m string) bool { return strings.Contains(s, m) }) {
				return true
			}
		}
		return false
	}
	// The connections of the test before this one end in the background.
	waitFor(t, "the connections of earlier tests to go", func() bool { return !reported() })
	protos := new(http.Protocols)
	protos.SetUnencryptedHTTP2(true)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Protocols: protos, Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	tr := &http.Transport{Protocols: protos}
	res, err := (&http.Client{Transport: tr}).Get("http://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	if res.ProtoMajor != 2 {
		t.Fatalf("%s", res.Proto)
	}
	waitFor(t, "the open connection to be reported", reported)
	tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	_ = srv.Close()
	<-done
	waitFor(t, "the closed connection to go", func() bool { return !reported() })
}
