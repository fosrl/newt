package holepunch

import (
	"testing"
	"time"
)

// TestShouldRefreshResolution covers the staleness decision the
// runMultipleExitNodes loop uses to re-resolve exit-node hostnames:
// without it, a DNS change (failover, migration, external-dns) never
// takes effect until restart (#355).
func TestShouldRefreshResolution(t *testing.T) {
	now := time.Now()

	cases := []struct {
		name          string
		resolvedAt    time.Time
		resolvedCount int
		want          bool
	}{
		{"fresh resolution", now, 2, false},
		{"just under TTL", now.Add(-exitNodeResolveTTL + time.Second), 2, false},
		{"at TTL", now.Add(-exitNodeResolveTTL), 2, true},
		{"past TTL", now.Add(-exitNodeResolveTTL - time.Minute), 2, true},
		{"never resolved (zero time)", time.Time{}, 0, true},
		{"empty despite recent attempt", now, 0, true},
	}
	for _, tc := range cases {
		if got := shouldRefreshResolution(tc.resolvedAt, now, tc.resolvedCount); got != tc.want {
			t.Errorf("%s: shouldRefreshResolution(%v, now, %d) = %v, want %v",
				tc.name, tc.resolvedAt, tc.resolvedCount, got, tc.want)
		}
	}
}
