//go:build darwin && !ios

package authdaemon

import (
	"slices"
	"testing"
)

func TestHighestUID(t *testing.T) {
	list := "_www   70\nnobody -2\nalice  501\np-bob  503\nadcached 1234567890\n"
	if got := highestUID(list); got != 503 {
		t.Fatalf("got %d, want 503", got)
	}
	if got := highestUID("root 0\n"); got != minUID-1 {
		t.Fatalf("no regular users: got %d, want %d", got, minUID-1)
	}
}

func TestDirectGroups(t *testing.T) {
	list := "admin   root p-bob\np-bob   root\n_empty\nstaff   root p-bobby\ndev     p-bob\n"
	if got := directGroups(list, "p-bob"); !slices.Equal(got, []string{"admin", "dev"}) {
		t.Fatalf("got %v, want [admin dev]", got)
	}
}
