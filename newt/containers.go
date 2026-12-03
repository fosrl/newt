package newt

import (
	"fmt"

	"github.com/fosrl/newt/docker"
	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/websocket"
)

// maxContainersPerChunk caps how many containers travel in one WebSocket message.
// A container carrying full metadata (labels, ports, networks) serializes to
// roughly 1-5KB, so 15 of them stay near 15-75KB. That keeps a message inside
// the 64KB buffers Traefik and nginx use by default. A larger frame can be
// truncated or dropped by an intermediary proxy, and the server then never
// receives the list at all.
const maxContainersPerChunk = 15

// containerMessage is one WebSocket payload carrying all or part of a container list.
type containerMessage map[string]interface{}

// buildContainerMessages splits a container list into the payloads to send.
//
// A list no longer than maxContainersPerChunk becomes a single message with no
// chunk metadata, which is exactly what a server already understands today.
// A longer list becomes one message per chunk, each tagged with batchId.
//
// The tag matters because two sends can overlap: a manual fetch request and a
// Docker event can fire at the same moment. Untagged chunks from the two sends
// would be accumulated into one corrupted list.
func buildContainerMessages(containers []docker.Container, batchId string) []containerMessage {
	if len(containers) <= maxContainersPerChunk {
		return []containerMessage{{"containers": containers}}
	}

	totalChunks := (len(containers) + maxContainersPerChunk - 1) / maxContainersPerChunk
	messages := make([]containerMessage, 0, totalChunks)
	for start := 0; start < len(containers); start += maxContainersPerChunk {
		end := start + maxContainersPerChunk
		if end > len(containers) {
			end = len(containers)
		}
		messages = append(messages, containerMessage{
			"containers":  containers[start:end],
			"chunkIndex":  start / maxContainersPerChunk,
			"totalChunks": totalChunks,
			"batchId":     batchId,
		})
	}
	return messages
}

// sendContainerList sends the Docker container list to the server, splitting it
// across several messages when it is long enough to risk being dropped in transit.
func sendContainerList(client *websocket.Client, containers []docker.Container) error {
	batchId := generateChainId()
	messages := buildContainerMessages(containers, batchId)

	if len(messages) == 1 {
		return client.SendMessage("newt/socket/containers", messages[0])
	}

	logger.Info("Sending %d containers in %d messages (batch=%s)", len(containers), len(messages), batchId)
	for i, message := range messages {
		if err := client.SendMessage("newt/socket/containers", message); err != nil {
			return fmt.Errorf("failed to send container chunk %d/%d (batch=%s): %w", i+1, len(messages), batchId, err)
		}
		logger.Debug("Sent container chunk %d/%d (batch=%s)", i+1, len(messages), batchId)
	}
	return nil
}
