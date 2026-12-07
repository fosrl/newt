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

// sendContainerList sends the container list to the server, splitting it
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
// kubernetesServices returns the annotated Kubernetes Services as containers,
// or nil when Kubernetes monitoring is not running.
func (n *Newt) kubernetesServices() []docker.Container {
	if n.k8sMonitor == nil {
		return nil
	}
	return n.k8sMonitor.List()
}

// containerSourcesEnabled reports whether Docker or Kubernetes is configured.
func (n *Newt) containerSourcesEnabled() bool {
	return n.config.DockerSocket != "" || n.k8sMonitor != nil
}

// collectContainers returns the combined, freshly gathered list of Docker
// containers and Kubernetes Services. The server treats this list as the full
// desired state, so both sources must be included in every update.
func (n *Newt) collectContainers() ([]docker.Container, error) {
	containers := []docker.Container{}

	if n.config.DockerSocket != "" {
		dockerContainers, err := docker.ListContainers(n.config.DockerSocket, n.config.DockerEnforceNetworkValidation)
		if err != nil {
			return nil, err
		}
		containers = append(containers, dockerContainers...)
	}

	return append(containers, n.kubernetesServices()...), nil
}

// sendContainers sends the container list to the server, in chunks when it is
// long (see sendContainerList).
func (n *Newt) sendContainers(containers []docker.Container) error {
	return sendContainerList(n.client, containers)
}

// onDockerContainers handles a changed Docker container list.
func (n *Newt) onDockerContainers(dockerContainers []docker.Container) {
	containers := append(append([]docker.Container{}, dockerContainers...), n.kubernetesServices()...)
	logger.Debug("Docker event detected, sending updated container list (%d containers)", len(containers))
	if err := n.sendContainers(containers); err != nil {
		logger.Error("Failed to send updated container list after Docker event: %v", err)
	} else {
		logger.Debug("Updated container list sent successfully")
	}
}

// onKubernetesServices handles a changed Kubernetes Service list.
//
// It uses the Services it is given rather than reading them back through
// n.k8sMonitor: the monitor delivers the initial list from inside Start(),
// before n.k8sMonitor is assigned, and reading it then would send a list
// without the Services, which the server treats as "delete them".
func (n *Newt) onKubernetesServices(services []docker.Container) {
	containers := []docker.Container{}
	if n.config.DockerSocket != "" {
		dockerContainers, err := docker.ListContainers(n.config.DockerSocket, n.config.DockerEnforceNetworkValidation)
		if err != nil {
			logger.Error("Failed to list Docker containers after Kubernetes Service change: %v", err)
			return
		}
		containers = append(containers, dockerContainers...)
	}
	containers = append(containers, services...)

	logger.Debug("Kubernetes Service change detected, sending updated container list (%d entries)", len(containers))
	if err := n.sendContainers(containers); err != nil {
		logger.Error("Failed to send updated container list after Kubernetes Service change: %v", err)
	}
}
