package docker

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestEventMonitorReconnectsAfterStreamEnds(t *testing.T) {
	var connections atomic.Int32
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/events"):
			w.Header().Set("Content-Type", "application/json")
			if connections.Add(1) == 1 {
				// End the first stream early, which the client reports as unexpected EOF.
				w.Header().Set("Content-Length", "1000")
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusOK)
			fmt.Fprintln(w, `{"Type":"container","Action":"start","Actor":{"ID":"0123456789abcdef"}}`)
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-done:
			}
		case strings.HasSuffix(r.URL.Path, "/containers/json"):
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, "[]")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	defer close(done)

	called := make(chan struct{}, 1)
	em, err := NewEventMonitor(srv.URL, false, func(containers []Container) {
		select {
		case called <- struct{}{}:
		default:
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := em.Start(); err != nil {
		t.Fatal(err)
	}
	defer em.Stop()

	select {
	case <-called:
	case <-time.After(10 * time.Second):
		t.Fatalf("no container event processed after reconnecting (%d event stream connections)", connections.Load())
	}
}
