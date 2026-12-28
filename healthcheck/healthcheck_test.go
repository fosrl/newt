package healthcheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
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

// The status has to reach the server again even when no target changed, since
// the first report can be lost.
func TestResendStatusWithoutChange(t *testing.T) {
	reports := make(chan map[int]*Target, 10)
	m := NewMonitor(func(targets map[int]*Target) { reports <- targets }, false)
	defer m.Stop()

	// Disabled, so nothing but the resend reports it
	if err := m.AddTarget(Config{ID: 1}); err != nil {
		t.Fatal(err)
	}
	m.targets[1].Status = StatusHealthy

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.ResendStatus(ctx, 10*time.Millisecond)

	for i := 0; i < 2; i++ {
		select {
		case targets := <-reports:
			if targets[1] == nil || targets[1].Status != StatusHealthy {
				t.Fatalf("report %d: got %+v, want target 1 healthy", i, targets[1])
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("report %d never arrived", i)
		}
	}
}
