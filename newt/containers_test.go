package newt

import (
	"fmt"
	"testing"

	"github.com/fosrl/newt/docker"
)

func makeContainers(count int) []docker.Container {
	containers := make([]docker.Container, count)
	for i := range containers {
		containers[i] = docker.Container{
			ID:   fmt.Sprintf("id-%d", i),
			Name: fmt.Sprintf("container-%d", i),
		}
	}
	return containers
}

// A list that already fits must keep the exact shape an older server expects:
// one message holding every container, carrying no chunk metadata at all.
func TestBuildContainerMessagesSendsShortListUnchunked(t *testing.T) {
	for _, count := range []int{0, 1, maxContainersPerChunk - 1, maxContainersPerChunk} {
		messages := buildContainerMessages(makeContainers(count), "batch")

		if len(messages) != 1 {
			t.Fatalf("%d containers: got %d messages, want 1", count, len(messages))
		}
		for _, key := range []string{"chunkIndex", "totalChunks", "batchId"} {
			if _, ok := messages[0][key]; ok {
				t.Errorf("%d containers: message carries %q, want it absent", count, key)
			}
		}
		got, ok := messages[0]["containers"].([]docker.Container)
		if !ok {
			t.Fatalf("%d containers: payload is %T, want []docker.Container", count, messages[0]["containers"])
		}
		if len(got) != count {
			t.Errorf("%d containers: payload holds %d, want %d", count, len(got), count)
		}
	}
}

// Past the cap the list is split, every chunk is tagged, and nothing is lost or
// reordered on the way through.
func TestBuildContainerMessagesChunksLongList(t *testing.T) {
	const count = 55
	messages := buildContainerMessages(makeContainers(count), "batch-1")

	wantChunks := 4 // 15 + 15 + 15 + 10
	if len(messages) != wantChunks {
		t.Fatalf("got %d messages, want %d", len(messages), wantChunks)
	}

	var seen []docker.Container
	for i, message := range messages {
		if got := message["chunkIndex"]; got != i {
			t.Errorf("message %d: chunkIndex is %v, want %d", i, got, i)
		}
		if got := message["totalChunks"]; got != wantChunks {
			t.Errorf("message %d: totalChunks is %v, want %d", i, got, wantChunks)
		}
		if got := message["batchId"]; got != "batch-1" {
			t.Errorf("message %d: batchId is %v, want batch-1", i, got)
		}

		chunk := message["containers"].([]docker.Container)
		if i < wantChunks-1 && len(chunk) != maxContainersPerChunk {
			t.Errorf("message %d: holds %d containers, want %d", i, len(chunk), maxContainersPerChunk)
		}
		seen = append(seen, chunk...)
	}

	if len(seen) != count {
		t.Fatalf("chunks hold %d containers in total, want %d", len(seen), count)
	}
	for i, container := range seen {
		if want := fmt.Sprintf("id-%d", i); container.ID != want {
			t.Fatalf("container %d is %q, want %q", i, container.ID, want)
		}
	}
}

// One past the cap is the boundary that decides chunked vs unchunked.
func TestBuildContainerMessagesSplitsJustOverTheCap(t *testing.T) {
	messages := buildContainerMessages(makeContainers(maxContainersPerChunk+1), "batch")

	if len(messages) != 2 {
		t.Fatalf("got %d messages, want 2", len(messages))
	}
	if got := len(messages[0]["containers"].([]docker.Container)); got != maxContainersPerChunk {
		t.Errorf("first chunk holds %d containers, want %d", got, maxContainersPerChunk)
	}
	if got := len(messages[1]["containers"].([]docker.Container)); got != 1 {
		t.Errorf("second chunk holds %d containers, want 1", got)
	}
}

// Overlapping sends must stay distinguishable, which is the whole point of the tag.
func TestBuildContainerMessagesTagsEachBatchSeparately(t *testing.T) {
	first := buildContainerMessages(makeContainers(20), "batch-a")
	second := buildContainerMessages(makeContainers(20), "batch-b")

	for i, message := range first {
		if got := message["batchId"]; got != "batch-a" {
			t.Errorf("first batch message %d: batchId is %v, want batch-a", i, got)
		}
	}
	for i, message := range second {
		if got := message["batchId"]; got != "batch-b" {
			t.Errorf("second batch message %d: batchId is %v, want batch-b", i, got)
		}
	}
}
