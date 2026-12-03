package routing

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type fakeGateway struct {
	mu      sync.Mutex
	packets [][]byte
	closed  bool
}

func (g *fakeGateway) Send(p []byte) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.packets = append(g.packets, append([]byte(nil), p...))
	return nil
}
func (g *fakeGateway) Close() { g.mu.Lock(); defer g.mu.Unlock(); g.closed = true }
func udp(src, dst string, port uint16) []byte {
	b := make([]byte, 28)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], 28)
	b[8] = 64
	b[9] = 17
	s := netip.MustParseAddr(src).As4()
	d := netip.MustParseAddr(dst).As4()
	copy(b[12:16], s[:])
	copy(b[16:20], d[:])
	binary.BigEndian.PutUint16(b[20:22], port)
	binary.BigEndian.PutUint16(b[22:24], 53)
	binary.BigEndian.PutUint16(b[24:26], 8)
	binary.BigEndian.PutUint16(b[10:12], checksum(b[:20]))
	return b
}
func TestGroupIsolation(t *testing.T) {
	d := New()
	defer func() { _ = d.Close() }()
	a, b := &fakeGateway{}, &fakeGateway{}
	d.Assign("one", "br", netip.MustParseAddr("10.1.0.2"))
	d.Assign("two", "au", netip.MustParseAddr("10.1.0.3"))
	d.Attach("br", 1, a)
	d.Attach("au", 2, b)
	d.Forward(udp("10.1.0.2", "8.8.8.8", 1000))
	d.Forward(udp("10.1.0.3", "8.8.8.8", 1001))
	d.Forward(udp("10.1.0.4", "8.8.8.8", 1002))
	d.Forward(udp("10.1.0.2", "10.1.0.3", 1003))
	if len(a.packets) != 1 || len(b.packets) != 1 {
		t.Fatal("wrong routing")
	}
	d.Receive("au", 2, udp("8.8.8.8", "10.1.0.2", 53))
	if len(d.output) != 0 {
		t.Fatal("cross group reply")
	}
	d.Detach("br")
	d.Forward(udp("10.1.0.3", "1.1.1.1", 1004))
	if len(b.packets) != 2 {
		t.Fatal("other group stopped")
	}
}
func TestFragmentReassembly(t *testing.T) {
	full := udp("10.1.0.2", "8.8.8.8", 1000)
	full = append(full, make([]byte, 8)...)
	binary.BigEndian.PutUint16(full[2:4], uint16(len(full)))
	full[10], full[11] = 0, 0
	binary.BigEndian.PutUint16(full[10:12], checksum(full[:20]))
	first := append([]byte(nil), full[:28]...)
	binary.BigEndian.PutUint16(first[2:4], 28)
	binary.BigEndian.PutUint16(first[6:8], 0x2000)
	first[10], first[11] = 0, 0
	binary.BigEndian.PutUint16(first[10:12], checksum(first[:20]))
	last := append(append([]byte(nil), full[:20]...), full[28:]...)
	binary.BigEndian.PutUint16(last[2:4], 28)
	binary.BigEndian.PutUint16(last[6:8], 1)
	last[10], last[11] = 0, 0
	binary.BigEndian.PutUint16(last[10:12], checksum(last[:20]))
	r := reassembly{}
	if _, ok := r.add(last, "a", time.Now()); ok {
		t.Fatal("incomplete accepted")
	}
	got, ok := r.add(first, "a", time.Now())
	if !ok || len(got) != len(full) {
		t.Fatal("reassembly failed")
	}
	r = reassembly{}
	_, _ = r.add(first, "a", time.Now())
	if _, ok := r.add(first, "a", time.Now()); ok || len(r.entries) != 0 {
		t.Fatal("overlap accepted")
	}
}
func TestQueueBoundAndClose(t *testing.T) {
	d := New()
	_ = d.Close()
	_ = d.Close()
	if _, err := d.Read([][]byte{make([]byte, 1500)}, make([]int, 1), 0); err == nil {
		t.Fatal("read after close")
	}
}

type blockedGateway struct{ entered, release chan struct{} }

func (g *blockedGateway) Send([]byte) error { close(g.entered); <-g.release; return nil }
func (g *blockedGateway) Close()            {}
func TestSlowGroupDoesNotBlockAnotherAndDetachWaits(t *testing.T) {
	d := New()
	defer func() { _ = d.Close() }()
	slow := &blockedGateway{entered: make(chan struct{}), release: make(chan struct{})}
	fast := &fakeGateway{}
	d.Assign("one", "slow", netip.MustParseAddr("10.1.0.2"))
	d.Assign("two", "fast", netip.MustParseAddr("10.1.0.3"))
	d.Attach("slow", 1, slow)
	d.Attach("fast", 2, fast)
	sent := make(chan struct{})
	go func() { d.Forward(udp("10.1.0.2", "8.8.8.8", 1000)); close(sent) }()
	<-slow.entered
	other := make(chan struct{})
	go func() { d.Forward(udp("10.1.0.3", "8.8.8.8", 1001)); close(other) }()
	select {
	case <-other:
	case <-time.After(time.Second):
		close(slow.release)
		t.Fatal("slow group blocked independent traffic")
	}
	detached := make(chan struct{})
	go func() { d.Detach("slow"); close(detached) }()
	select {
	case <-detached:
		close(slow.release)
		t.Fatal("detached while forwarding in flight")
	case <-time.After(10 * time.Millisecond):
	}
	close(slow.release)
	<-sent
	<-detached
}
