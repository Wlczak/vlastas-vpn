package routertun

import (
	"gvisor.dev/gvisor/pkg/tcpip"
	"sync"
	"time"
)

// scopedClock also owns timers which netstack does not stop in Stack.Close
// (notably the NAT connection reaper). A closed gateway cannot reschedule them.
type scopedClock struct {
	tcpip.Clock
	mu      sync.Mutex
	closed  bool
	timers  map[*scopedTimer]struct{}
	workers sync.WaitGroup
}
type scopedTimer struct {
	owner *scopedClock
	timer tcpip.Timer
}

func newClock() *scopedClock {
	return &scopedClock{Clock: tcpip.NewStdClock(), timers: map[*scopedTimer]struct{}{}}
}
func (c *scopedClock) AfterFunc(delay time.Duration, f func()) tcpip.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &scopedTimer{owner: c}
	if c.closed {
		return t
	}
	c.timers[t] = struct{}{}
	t.timer = c.Clock.AfterFunc(delay, func() {
		c.mu.Lock()
		delete(c.timers, t)
		if c.closed {
			c.mu.Unlock()
			return
		}
		c.workers.Add(1)
		c.mu.Unlock()
		defer c.workers.Done()
		f()
	})
	return t
}
func (t *scopedTimer) Stop() bool {
	c := t.owner
	c.mu.Lock()
	defer c.mu.Unlock()
	if t.timer == nil {
		return false
	}
	stopped := t.timer.Stop()
	if stopped {
		delete(c.timers, t)
	}
	return stopped
}
func (t *scopedTimer) Reset(delay time.Duration) {
	c := t.owner
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || t.timer == nil {
		return
	}
	c.timers[t] = struct{}{}
	t.timer.Reset(delay)
}
func (c *scopedClock) Close() {
	c.mu.Lock()
	c.closed = true
	for t := range c.timers {
		t.timer.Stop()
		delete(c.timers, t)
	}
	c.mu.Unlock()
	c.workers.Wait()
}
