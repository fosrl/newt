package healthcheck

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestConcurrentStatusSnapshotNoRace exercises the monitor goroutine updating a
// target's status while status snapshots are taken concurrently (as the status
// reporter does via GetTargets). It must be run with -race; before the target
// lock was introduced, getAllTargetsUnsafe copied the whole Target struct while
// the monitor goroutine mutated it, which the race detector flagged.
func TestConcurrentStatusSnapshotNoRace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	host, port := splitHostPort(t, srv.URL)

	m := NewMonitor(func(map[int]*Target) {}, false)
	defer m.Stop()

	cfg := Config{
		ID: 1, Enabled: true, Mode: "http", Scheme: "http",
		Hostname: host, Port: port, Path: "/", Status: 200,
		Interval: 1, Timeout: 2,
	}
	if err := m.AddTarget(cfg); err != nil {
		t.Fatal(err)
	}

	// Hammer the snapshot path while the monitor goroutine runs its checks.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = m.GetTargets()
				}
			}
		}()
	}

	// Force repeated status field writes by re-adding (Replacing) the target,
	// mirroring the reconnect path that first surfaced the race.
	for i := 0; i < 20; i++ {
		_ = m.AddTarget(cfg)
		time.Sleep(20 * time.Millisecond)
	}

	close(stop)
	wg.Wait()

	if got := m.GetTargets(); got[1] == nil {
		t.Fatal("target 1 missing after churn")
	}
}

func splitHostPort(t *testing.T, rawURL string) (string, int) {
	t.Helper()
	hp := strings.TrimPrefix(rawURL, "http://")
	i := strings.LastIndex(hp, ":")
	if i < 0 {
		t.Fatalf("no port in %q", rawURL)
	}
	port, err := strconv.Atoi(hp[i+1:])
	if err != nil {
		t.Fatalf("bad port in %q: %v", rawURL, err)
	}
	return hp[:i], port
}

func TestCallbackWhenLastErrorChangesWhileUnhealthy(t *testing.T) {
	var statusCode atomic.Int32
	statusCode.Store(http.StatusInternalServerError)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(statusCode.Load()))
	}))
	defer srv.Close()

	host, port := splitHostPort(t, srv.URL)

	calls := make(chan map[int]*Target, 10)
	m := NewMonitor(func(targets map[int]*Target) { calls <- targets }, false)
	defer m.Stop()

	cfg := Config{
		ID: 1, Enabled: true, Mode: "http", Scheme: "http",
		Hostname: host, Port: port, Path: "/", Method: "GET", Status: 200,
		Interval: 1, UnhealthyInterval: 1, Timeout: 2,
		HealthyThreshold: 1, UnhealthyThreshold: 1,
	}
	if err := m.AddTarget(cfg); err != nil {
		t.Fatal(err)
	}

	next := func() map[int]*Target {
		t.Helper()
		select {
		case targets := <-calls:
			return targets
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for health check callback")
			return nil
		}
	}

	first := next()
	if first[1].Status != StatusUnhealthy {
		t.Fatalf("expected unhealthy after first check, got %s", first[1].Status)
	}
	if !strings.Contains(first[1].LastError, "500") {
		t.Fatalf("expected last error to mention 500, got %q", first[1].LastError)
	}

	statusCode.Store(http.StatusNotFound)

	second := next()
	if second[1].Status != StatusUnhealthy {
		t.Fatalf("expected still unhealthy after error change, got %s", second[1].Status)
	}
	if !strings.Contains(second[1].LastError, "404") {
		t.Fatalf("expected last error to mention 404, got %q", second[1].LastError)
	}
}
