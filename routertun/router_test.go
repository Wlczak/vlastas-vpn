package routertun

import (
	"net/netip"
	"testing"
	"time"
)

func TestCloseUnblocksRead(t *testing.T) {
	r := New()
	defer r.Close()
	i, err := r.CreateInterface(1, netip.MustParseAddr("10.1.0.1"), 24, 1420, false)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _, _ = i.TUN.Read([][]byte{make([]byte, 1500)}, make([]int, 1), 0) }()
	_ = i.TUN.Close()
	_ = i.TUN.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("read stuck after close")
	}
}
