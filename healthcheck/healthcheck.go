package healthcheck

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fosrl/newt/logger"
)

// Health represents the health status of a target
type Health int

const (
	StatusUnknown Health = iota
	StatusHealthy
	StatusUnhealthy
)

func (s Health) String() string {
	switch s {
	case StatusHealthy:
		return "healthy"
	case StatusUnhealthy:
		return "unhealthy"
	default:
		return "unknown"
	}
}

// Config holds the health check configuration for a target
type Config struct {
	ID                 int               `json:"id"`
	Enabled            bool              `json:"hcEnabled"`
	Path               string            `json:"hcPath"`
	Scheme             string            `json:"hcScheme"`
	Mode               string            `json:"hcMode"`
	Hostname           string            `json:"hcHostname"`
	Port               int               `json:"hcPort"`
	Interval           int               `json:"hcInterval"`          // in seconds
	UnhealthyInterval  int               `json:"hcUnhealthyInterval"` // in seconds
	Timeout            int               `json:"hcTimeout"`           // in seconds
	FollowRedirects    *bool             `json:"hcFollowRedirects"`
	Headers            map[string]string `json:"hcHeaders"`
	Method             string            `json:"hcMethod"`
	Status             int               `json:"hcStatus"` // HTTP status code
	TLSServerName      string            `json:"hcTlsServerName"`
	HealthyThreshold   int               `json:"hcHealthyThreshold"`   // consecutive successes required to become healthy
	UnhealthyThreshold int               `json:"hcUnhealthyThreshold"` // consecutive failures required to become unhealthy
}

// Target represents a health check target with its current status
type Target struct {
	Config Config `json:"config"`
	// mu guards the mutable status fields below (Status, LastCheck, LastError,
	// CheckCount, consecutiveSuccesses, consecutiveFailures). They are written by
	// the target's monitor goroutine and read concurrently when snapshotting for
	// status reporting. Config and the runtime fields (timer/ctx/cancel/client)
	// are set once at creation and are not guarded by this mutex.
	mu                   sync.Mutex
	Status               Health    `json:"status"`
	LastCheck            time.Time `json:"lastCheck"`
	LastError            string    `json:"lastError,omitempty"`
	CheckCount           int       `json:"checkCount"`
	timer                *time.Timer
	ctx                  context.Context
	cancel               context.CancelFunc
	client               *http.Client
	consecutiveSuccesses int
	consecutiveFailures  int
}

// snapshot returns a copy of the target's reported state taken under the target
// lock, so status reporting never races with the monitor goroutine's updates.
// Runtime-only fields (timer/ctx/cancel/client) are intentionally omitted -
// callers only read the reported status fields.
func (t *Target) snapshot() *Target {
	t.mu.Lock()
	defer t.mu.Unlock()
	return &Target{
		Config:     t.Config,
		Status:     t.Status,
		LastCheck:  t.LastCheck,
		LastError:  t.LastError,
		CheckCount: t.CheckCount,
	}
}

// StatusChangeCallback is called when any target's status changes
type StatusChangeCallback func(targets map[int]*Target)

// Monitor manages health check targets and their monitoring
type Monitor struct {
	targets     map[int]*Target
	mutex       sync.RWMutex
	callback    StatusChangeCallback
	enforceCert bool
}

// NewMonitor creates a new health check monitor
func NewMonitor(callback StatusChangeCallback, enforceCert bool) *Monitor {
	logger.Debug("Creating new health check monitor with certificate enforcement: %t", enforceCert)

	return &Monitor{
		targets:     make(map[int]*Target),
		callback:    callback,
		enforceCert: enforceCert,
	}
}

// parseHeaders parses the headers string into a map
func parseHeaders(headersStr string) map[string]string {
	headers := make(map[string]string)
	if headersStr == "" {
		return headers
	}

	// Try to parse as JSON first
	if err := json.Unmarshal([]byte(headersStr), &headers); err == nil {
		return headers
	}

	// Fallback to simple key:value parsing
	pairs := strings.Split(headersStr, ",")
	for _, pair := range pairs {
		kv := strings.SplitN(strings.TrimSpace(pair), ":", 2)
		if len(kv) == 2 {
			headers[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
		}
	}
	return headers
}

// AddTarget adds a new health check target
func (m *Monitor) AddTarget(config Config) error {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	logger.Info("Adding health check target: ID=%d, hostname=%s, port=%d, enabled=%t",
		config.ID, config.Hostname, config.Port, config.Enabled)

	return m.addTargetUnsafe(config)
}

// AddTargets adds multiple health check targets in bulk
func (m *Monitor) AddTargets(configs []Config) error {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	logger.Debug("Adding %d health check targets in bulk", len(configs))

	for _, config := range configs {
		if err := m.addTargetUnsafe(config); err != nil {
			logger.Error("Failed to add target %d: %v", config.ID, err)
			return fmt.Errorf("failed to add target %d: %v", config.ID, err)
		}
		logger.Debug("Successfully added target: ID=%d, hostname=%s", config.ID, config.Hostname)
	}

	// Don't notify callback immediately - let the initial health checks complete first
	// The callback will be triggered when the first health check results are available

	logger.Debug("Successfully added all %d health check targets", len(configs))
	return nil
}

// addTargetUnsafe adds a target without acquiring the mutex (internal method)
func (m *Monitor) addTargetUnsafe(config Config) error {
	// Set defaults
	if config.Scheme == "" {
		config.Scheme = "http"
	}
	if config.Mode == "" {
		config.Mode = "http"
	}
	if config.Method == "" {
		config.Method = "GET"
	}
	if config.Interval == 0 {
		config.Interval = 30
	}
	if config.UnhealthyInterval == 0 {
		config.UnhealthyInterval = 30
	}
	if config.Timeout == 0 {
		config.Timeout = 5
	}
	if config.HealthyThreshold == 0 {
		config.HealthyThreshold = 1
	}
	if config.UnhealthyThreshold == 0 {
		config.UnhealthyThreshold = 1
	}

	logger.Debug("Target %d configuration: mode=%s, scheme=%s, method=%s, interval=%ds, timeout=%ds, healthyThreshold=%d, unhealthyThreshold=%d",
		config.ID, config.Mode, config.Scheme, config.Method, config.Interval, config.Timeout,
		config.HealthyThreshold, config.UnhealthyThreshold)

	// Parse headers if provided as string
	if len(config.Headers) == 0 && config.Path != "" {
		// This is a simplified header parsing - in real use you might want more robust parsing
		config.Headers = make(map[string]string)
	}

	// Remove existing target if it exists
	if existing, exists := m.targets[config.ID]; exists {
		logger.Info("Replacing existing target with ID %d", config.ID)
		existing.cancel()
	}

	// Create new target
	ctx, cancel := context.WithCancel(context.Background())
	target := &Target{
		Config: config,
		Status: StatusUnknown,
		ctx:    ctx,
		cancel: cancel,
		client: &http.Client{
			CheckRedirect: func() func(*http.Request, []*http.Request) error {
				// Default to following redirects if not explicitly configured
				followRedirects := config.FollowRedirects == nil || *config.FollowRedirects
				if !followRedirects {
					return func(req *http.Request, via []*http.Request) error {
						return http.ErrUseLastResponse
					}
				}
				return nil
			}(),
			Transport: &http.Transport{
				// Disable keep-alives so each health check uses a fresh connection.
				// Reusing idle connections causes spurious timeouts when the remote
				// server closes the connection between long check intervals.
				DisableKeepAlives: true,
				TLSClientConfig: &tls.Config{
					// Configure TLS settings based on certificate enforcement
					InsecureSkipVerify: !m.enforceCert,
					// Use SNI TLS header if present
					ServerName: config.TLSServerName,
				},
			},
		},
	}

	m.targets[config.ID] = target

	// Start monitoring if enabled
	if config.Enabled {
		logger.Info("Starting monitoring for target %d (%s:%d)", config.ID, config.Hostname, config.Port)
		go m.monitorTarget(target)
	} else {
		logger.Debug("Target %d added but monitoring is disabled", config.ID)
	}

	return nil
}

// RemoveTarget removes a health check target
func (m *Monitor) RemoveTarget(id int) error {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	target, exists := m.targets[id]
	if !exists {
		logger.Warn("Attempted to remove non-existent target with ID %d", id)
		return fmt.Errorf("target with id %d not found", id)
	}

	logger.Info("Removing health check target: ID=%d", id)
	target.cancel()
	delete(m.targets, id)

	// Notify callback of status change
	if m.callback != nil {
		go m.callback(m.getAllTargetsUnsafe())
	}

	logger.Info("Successfully removed target %d", id)
	return nil
}

// RemoveTargets removes multiple health check targets
func (m *Monitor) RemoveTargets(ids []int) error {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	logger.Info("Removing %d health check targets", len(ids))
	var notFound []int

	for _, id := range ids {
		target, exists := m.targets[id]
		if !exists {
			notFound = append(notFound, id)
			logger.Warn("Target with ID %d not found during bulk removal", id)
			continue
		}

		logger.Debug("Removing target %d", id)
		target.cancel()
		delete(m.targets, id)
	}

	removedCount := len(ids) - len(notFound)
	logger.Info("Successfully removed %d targets", removedCount)

	// Notify callback of status change if any targets were removed
	if len(notFound) != len(ids) && m.callback != nil {
		go m.callback(m.getAllTargetsUnsafe())
	}

	if len(notFound) > 0 {
		logger.Error("Some targets not found during removal: %v", notFound)
		return fmt.Errorf("targets not found: %v", notFound)
	}

	return nil
}

// RemoveTargetsByID is a convenience method that accepts either a single ID or multiple IDs
func (m *Monitor) RemoveTargetsByID(ids ...int) error {
	return m.RemoveTargets(ids)
}

// ResendStatus reports the current status of all targets every interval until
// ctx is done, whether or not anything changed. The server's copy can go stale
// without a change here: a write can fail, or it marks every target unhealthy
// while it thinks the site is offline.
func (m *Monitor) ResendStatus(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if targets := m.GetTargets(); len(targets) > 0 && m.callback != nil {
				m.callback(targets)
			}
		}
	}
}

// GetTargets returns a copy of all targets
func (m *Monitor) GetTargets() map[int]*Target {
	m.mutex.RLock()
	defer m.mutex.RUnlock()
	return m.getAllTargetsUnsafe()
}

// getAllTargetsUnsafe returns a copy of all targets without acquiring the mutex (internal method)
func (m *Monitor) getAllTargetsUnsafe() map[int]*Target {
	targets := make(map[int]*Target)
	for id, target := range m.targets {
		// Snapshot under the target lock to avoid racing with its monitor goroutine
		targets[id] = target.snapshot()
	}
	return targets
}

// getAllTargets returns a copy of all targets (deprecated, use GetTargets)
func (m *Monitor) getAllTargets() map[int]*Target {
	return m.GetTargets()
}

// monitorTarget monitors a single target
func (m *Monitor) monitorTarget(target *Target) {
	logger.Info("Starting health check monitoring for target %d (%s:%d)",
		target.Config.ID, target.Config.Hostname, target.Config.Port)

	// Initial check
	oldStatus := target.Status
	m.performHealthCheck(target)

	// Notify callback after initial check if status changed or if it's the first check
	if (oldStatus != target.Status || oldStatus == StatusUnknown) && m.callback != nil {
		logger.Info("Target %d initial status: %s", target.Config.ID, target.Status.String())
		go m.callback(m.GetTargets())
	}

	// Set up timer based on current status
	interval := time.Duration(target.Config.Interval) * time.Second
	if target.Status == StatusUnhealthy {
		interval = time.Duration(target.Config.UnhealthyInterval) * time.Second
	}

	logger.Debug("Target %d: initial check interval set to %v", target.Config.ID, interval)
	target.timer = time.NewTimer(interval)
	defer target.timer.Stop()

	for {
		select {
		case <-target.ctx.Done():
			logger.Info("Stopping health check monitoring for target %d", target.Config.ID)
			return
		case <-target.timer.C:
			oldStatus := target.Status
			m.performHealthCheck(target)

			// Update timer interval if status changed
			newInterval := time.Duration(target.Config.Interval) * time.Second
			if target.Status == StatusUnhealthy {
				newInterval = time.Duration(target.Config.UnhealthyInterval) * time.Second
			}

			if newInterval != interval {
				logger.Debug("Target %d: updating check interval from %v to %v due to status change",
					target.Config.ID, interval, newInterval)
				interval = newInterval
			}

			// Reset timer for next check with current interval
			target.timer.Reset(interval)

			// Notify callback if status changed
			if oldStatus != target.Status && m.callback != nil {
				logger.Info("Target %d status changed: %s -> %s",
					target.Config.ID, oldStatus.String(), target.Status.String())
				go m.callback(m.GetTargets())
			}
		}
	}
}

// performHealthCheck performs a health check on a target and applies threshold logic
func (m *Monitor) performHealthCheck(target *Target) {
	target.mu.Lock()
	target.CheckCount++
	target.LastCheck = time.Now()
	target.mu.Unlock()

	var passed bool
	var checkErr string

	// Perform the check without holding the target lock so status snapshots are
	// not blocked for the duration of a (potentially slow) network request.
	switch strings.ToLower(target.Config.Mode) {
	case "tcp":
		passed, checkErr = m.performTCPCheck(target)
	default:
		// "http", "https", or anything else falls through to HTTP
		passed, checkErr = m.performHTTPCheck(target)
	}

	target.mu.Lock()
	defer target.mu.Unlock()

	if passed {
		target.consecutiveFailures = 0
		target.consecutiveSuccesses++

		logger.Debug("Target %d: check passed (consecutive successes: %d / threshold: %d)",
			target.Config.ID, target.consecutiveSuccesses, target.Config.HealthyThreshold)

		if target.consecutiveSuccesses >= target.Config.HealthyThreshold {
			target.Status = StatusHealthy
			target.LastError = ""
		}
	} else {
		target.consecutiveSuccesses = 0
		target.consecutiveFailures++
		target.LastError = checkErr

		logger.Debug("Target %d: check failed (consecutive failures: %d / threshold: %d): %s",
			target.Config.ID, target.consecutiveFailures, target.Config.UnhealthyThreshold, checkErr)

		if target.consecutiveFailures >= target.Config.UnhealthyThreshold {
			target.Status = StatusUnhealthy
		}
	}
}

// performTCPCheck dials the target's host:port over TCP and returns whether it succeeded
func (m *Monitor) performTCPCheck(target *Target) (bool, string) {
	address := net.JoinHostPort(target.Config.Hostname, strconv.Itoa(target.Config.Port))
	timeout := time.Duration(target.Config.Timeout) * time.Second

	logger.Debug("Target %d: performing TCP health check to %s (timeout: %v)",
		target.Config.ID, address, timeout)

	ctx, cancel := context.WithTimeout(target.ctx, timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		msg := fmt.Sprintf("TCP dial failed: %v", err)
		logger.Warn("Target %d: %s", target.Config.ID, msg)
		return false, msg
	}
	conn.Close()

	logger.Debug("Target %d: TCP health check passed", target.Config.ID)
	return true, ""
}

// performHTTPCheck performs an HTTP/HTTPS health check and returns whether it succeeded
func (m *Monitor) performHTTPCheck(target *Target) (bool, string) {
	// Build URL (use net.JoinHostPort to properly handle IPv6 addresses with ports)
	host := target.Config.Hostname
	if target.Config.Port > 0 {
		host = net.JoinHostPort(target.Config.Hostname, strconv.Itoa(target.Config.Port))
	}
	url := fmt.Sprintf("%s://%s", target.Config.Scheme, host)
	if target.Config.Path != "" {
		if !strings.HasPrefix(target.Config.Path, "/") {
			url += "/"
		}
		url += target.Config.Path
	}

	logger.Debug("Target %d: performing HTTP health check %d to %s",
		target.Config.ID, target.CheckCount, url)

	if target.Config.Scheme == "https" {
		logger.Debug("Target %d: HTTPS health check with certificate enforcement: %t",
			target.Config.ID, m.enforceCert)
	}

	// Create request with timeout context, derived from the target's context so
	// that in-flight requests are cancelled immediately when the target is replaced.
	ctx, cancel := context.WithTimeout(target.ctx, time.Duration(target.Config.Timeout)*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, target.Config.Method, url, nil)
	if err != nil {
		msg := fmt.Sprintf("failed to create request: %v", err)
		logger.Warn("Target %d: %s", target.Config.ID, msg)
		return false, msg
	}

	// Add headers
	for key, value := range target.Config.Headers {
		// Handle Host header specially - it must be set on req.Host, not in headers
		if strings.EqualFold(key, "Host") {
			req.Host = value
		} else {
			req.Header.Set(key, value)
		}
	}

	// Perform request
	resp, err := target.client.Do(req)
	if err != nil {
		msg := fmt.Sprintf("request failed: %v", err)
		logger.Warn("Target %d: health check failed: %v", target.Config.ID, err)
		return false, msg
	}
	defer resp.Body.Close()

	// Check response status
	if target.Config.Status > 0 {
		// Check for specific status code
		logger.Debug("Target %d: checking status against expected code %d", target.Config.ID, target.Config.Status)
		if resp.StatusCode == target.Config.Status {
			logger.Debug("Target %d: health check passed (status: %d)", target.Config.ID, resp.StatusCode)
			return true, ""
		}
		msg := fmt.Sprintf("unexpected status code: %d (expected: %d)", resp.StatusCode, target.Config.Status)
		logger.Warn("Target %d: %s", target.Config.ID, msg)
		return false, msg
	}

	// Default: check for 2xx range
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		logger.Debug("Target %d: health check passed (status: %d)", target.Config.ID, resp.StatusCode)
		return true, ""
	}

	msg := fmt.Sprintf("unhealthy status code: %d", resp.StatusCode)
	logger.Warn("Target %d: health check failed with status code %d", target.Config.ID, resp.StatusCode)
	return false, msg
}

// Stop stops monitoring all targets
func (m *Monitor) Stop() {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	targetCount := len(m.targets)
	logger.Info("Stopping health check monitor with %d targets", targetCount)

	for id, target := range m.targets {
		logger.Debug("Stopping monitoring for target %d", id)
		target.cancel()
	}
	m.targets = make(map[int]*Target)

	logger.Info("Health check monitor stopped")
}

// EnableTarget enables monitoring for a specific target
func (m *Monitor) EnableTarget(id int) error {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	target, exists := m.targets[id]
	if !exists {
		logger.Warn("Attempted to enable non-existent target with ID %d", id)
		return fmt.Errorf("target with id %d not found", id)
	}

	if !target.Config.Enabled {
		logger.Info("Enabling health check monitoring for target %d", id)
		target.Config.Enabled = true
		target.cancel() // Stop existing monitoring

		ctx, cancel := context.WithCancel(context.Background())
		target.ctx = ctx
		target.cancel = cancel

		go m.monitorTarget(target)
	} else {
		logger.Debug("Target %d is already enabled", id)
	}

	return nil
}

// DisableTarget disables monitoring for a specific target
func (m *Monitor) DisableTarget(id int) error {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	target, exists := m.targets[id]
	if !exists {
		logger.Warn("Attempted to disable non-existent target with ID %d", id)
		return fmt.Errorf("target with id %d not found", id)
	}

	if target.Config.Enabled {
		logger.Info("Disabling health check monitoring for target %d", id)
		target.Config.Enabled = false
		target.cancel()
		target.mu.Lock()
		target.Status = StatusUnknown
		target.mu.Unlock()

		// Notify callback of status change
		if m.callback != nil {
			go m.callback(m.getAllTargetsUnsafe())
		}
	} else {
		logger.Debug("Target %d is already disabled", id)
	}

	return nil
}

// GetTargetIDs returns a slice of all current target IDs
func (m *Monitor) GetTargetIDs() []int {
	m.mutex.RLock()
	defer m.mutex.RUnlock()

	ids := make([]int, 0, len(m.targets))
	for id := range m.targets {
		ids = append(ids, id)
	}
	return ids
}

// SyncTargets synchronizes the current targets to match the desired set.
// It removes targets not in the desired set and adds targets that are missing.
func (m *Monitor) SyncTargets(desiredConfigs []Config) error {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	logger.Info("Syncing health check targets: %d desired targets", len(desiredConfigs))

	// Build a set of desired target IDs
	desiredIDs := make(map[int]Config)
	for _, config := range desiredConfigs {
		desiredIDs[config.ID] = config
	}

	// Find targets to remove (exist but not in desired set)
	var toRemove []int
	for id := range m.targets {
		if _, exists := desiredIDs[id]; !exists {
			toRemove = append(toRemove, id)
		}
	}

	// Remove targets that are not in the desired set
	for _, id := range toRemove {
		logger.Info("Sync: removing health check target %d", id)
		if target, exists := m.targets[id]; exists {
			target.cancel()
			delete(m.targets, id)
		}
	}

	// Add or update targets from the desired set
	var addedCount, updatedCount int
	for id, config := range desiredIDs {
		if existing, exists := m.targets[id]; exists {
			// Target exists - check if config changed and update if needed
			// For now, we'll replace it to ensure config is up to date
			logger.Debug("Sync: updating health check target %d", id)
			existing.cancel()
			delete(m.targets, id)
			if err := m.addTargetUnsafe(config); err != nil {
				logger.Error("Sync: failed to update target %d: %v", id, err)
				return fmt.Errorf("failed to update target %d: %v", id, err)
			}
			updatedCount++
		} else {
			// Target doesn't exist - add it
			logger.Debug("Sync: adding health check target %d", id)
			if err := m.addTargetUnsafe(config); err != nil {
				logger.Error("Sync: failed to add target %d: %v", id, err)
				return fmt.Errorf("failed to add target %d: %v", id, err)
			}
			addedCount++
		}
	}

	logger.Info("Sync complete: removed %d, added %d, updated %d targets",
		len(toRemove), addedCount, updatedCount)

	// Notify callback if any changes were made
	if (len(toRemove) > 0 || addedCount > 0 || updatedCount > 0) && m.callback != nil {
		go m.callback(m.getAllTargetsUnsafe())
	}

	return nil
}
