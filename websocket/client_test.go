package websocket

import (
	"sync"
	"testing"
)

// A dropped config message must keep forcing a sync even after later messages
// (e.g. newt/wg/connect) store the server's current version again.
func TestPingConfigVersion_StaleSurvivesNewVersions(t *testing.T) {
	c := &Client{}
	c.setConfigVersion(4)
	c.MarkConfigStale()
	c.setConfigVersion(7)

	if got := c.pingConfigVersion(); got != -1 {
		t.Fatalf("stale ping version = %d, want -1", got)
	}

	c.ClearConfigStale()
	if got := c.pingConfigVersion(); got != 7 {
		t.Fatalf("ping version after sync = %d, want 7", got)
	}
}

// A send racing reconnect (which clears c.conn under writeMux) must return
// "not connected", never dereference a nil connection. Before the check moved
// under writeMux this panicked in (*websocket.Conn).SetWriteDeadline.
func TestSendMessage_RacingReconnectDoesNotPanic(t *testing.T) {
	c := &Client{}
	// Initialize the package logger once up front: its lazy Init is not what
	// this test is about.
	_ = c.SendMessage("newt/ping", nil)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				_ = c.SendMessageNoLog("newt/receive-bandwidth", nil)
				_ = c.SendMessage("newt/ping", nil)
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				c.writeMux.Lock()
				c.conn = nil
				c.writeMux.Unlock()
			}
		}()
	}
	wg.Wait()
	if err := c.SendMessage("newt/ping", nil); err == nil || err.Error() != "not connected" {
		t.Fatalf("SendMessage with no connection = %v, want \"not connected\"", err)
	}
}
