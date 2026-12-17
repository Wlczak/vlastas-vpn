package routing

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func response(b []byte) []byte {
	b = append([]byte(nil), b...)
	src := append([]byte(nil), b[12:16]...)
	copy(b[12:16], b[16:20])
	copy(b[16:20], src)
	sp := binary.BigEndian.Uint16(b[20:22])
	binary.BigEndian.PutUint16(b[20:22], binary.BigEndian.Uint16(b[22:24]))
	binary.BigEndian.PutUint16(b[22:24], sp)
	b[10], b[11] = 0, 0
	binary.BigEndian.PutUint16(b[10:12], checksum(b[:20]))
	return b
}
func TestDrainExistingUDPAndDeadlineClock(t *testing.T) {
	now := time.Now()
	d := NewWithClock(func() time.Time { return now })
	g := &fakeGateway{}
	ip := netip.MustParseAddr("10.1.0.2")
	d.Assign("d", "g", ip)
	d.Attach("g", 1, g)
	p := udp(ip.String(), "8.8.8.8", 1000)
	d.Forward(p)
	d.BeginGroupDrain("g")
	d.Forward(udp(ip.String(), "8.8.8.8", 1001))
	d.Forward(p)
	if len(g.packets) != 2 {
		t.Fatal("new admitted or old dropped")
	}
	d.Receive("g", 1, response(p))
	if len(d.output) != 1 {
		t.Fatal("existing reply blocked")
	}
	now = now.Add(9 * time.Second)
	if d.Remaining("g", ip) != 1 {
		t.Fatal("expired early")
	}
	now = now.Add(time.Second)
	if d.Remaining("g", ip) != 0 {
		t.Fatal("not expired")
	}
	d.Forward(p)
	if len(g.packets) != 2 {
		t.Fatal("expired tuple reopened during drain")
	}
}
func TestMoveRejectsQueuedAndLateReplies(t *testing.T) {
	d := New()
	defer func() { _ = d.Close() }()
	ip := netip.MustParseAddr("10.1.0.2")
	d.Assign("d", "old", ip)
	d.Attach("old", 1, &fakeGateway{})
	d.Attach("new", 2, &fakeGateway{})
	p := udp(ip.String(), "8.8.8.8", 1000)
	d.Forward(p)
	d.Receive("old", 1, response(p))
	if len(d.output) != 1 {
		t.Fatal("no queued reply")
	}
	d.Assign("d", "new", ip)
	d.Receive("old", 1, response(p))
	if len(d.output) != 1 {
		t.Fatal("late reply accepted")
	}
	done := make(chan struct{})
	go func() { defer close(done); _, _ = d.Read([][]byte{make([]byte, 1500)}, make([]int, 1), 0) }()
	_ = d.Close()
	<-done
}
func tcp(src, dst string, sp, dp uint16, seq, ack uint32, flags byte) []byte {
	b := udp(src, dst, sp)
	b = append(b, make([]byte, 12)...)
	binary.BigEndian.PutUint16(b[2:4], 40)
	b[9] = 6
	binary.BigEndian.PutUint16(b[22:24], dp)
	binary.BigEndian.PutUint32(b[24:28], seq)
	binary.BigEndian.PutUint32(b[28:32], ack)
	b[32] = 0x50
	b[33] = flags
	binary.BigEndian.PutUint16(b[34:36], 65535)
	b[36], b[37] = 0, 0
	pseudo := make([]byte, 32)
	copy(pseudo, b[12:20])
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], 20)
	copy(pseudo[12:], b[20:])
	binary.BigEndian.PutUint16(b[36:38], checksum(pseudo))
	b[10], b[11] = 0, 0
	binary.BigEndian.PutUint16(b[10:12], checksum(b[:20]))
	return b
}
func TestTCPDrainWaitsForBothFINsAndACKs(t *testing.T) {
	d := New()
	defer func() { _ = d.Close() }()
	ip := netip.MustParseAddr("10.1.0.2")
	d.Assign("d", "g", ip)
	d.Attach("g", 1, &fakeGateway{})
	send := func(seq, ack uint32, f byte) { d.Forward(tcp(ip.String(), "8.8.8.8", 1000, 443, seq, ack, f)) }
	reply := func(seq, ack uint32, f byte) { d.Receive("g", 1, tcp("8.8.8.8", ip.String(), 443, 1000, seq, ack, f)) }
	send(100, 0, 2)
	reply(500, 101, 0x12)
	send(101, 501, 0x10)
	d.BeginGroupDrain("g")
	send(101, 501, 0x11)
	if d.Remaining("g", ip) != 1 {
		t.Fatal("closed on first FIN")
	}
	reply(501, 102, 0x10)
	if d.Remaining("g", ip) != 1 {
		t.Fatal("closed before responder FIN")
	}
	reply(501, 102, 0x11)
	send(102, 502, 0x10)
	if d.Remaining("g", ip) != 0 {
		t.Fatal("TCP closure not observed")
	}
}

func TestDeviceFlowLimitIsolatedUntilReassignment(t *testing.T) {
	const (
		group = "shared"
		limit = 4096
		dst   = "8.8.8.8"
	)
	now := time.Now()
	d := NewWithClock(func() time.Time { return now })
	t.Cleanup(func() { _ = d.Close() })
	g := &fakeGateway{}
	first := netip.MustParseAddr("10.1.0.2")
	second := netip.MustParseAddr("10.1.0.3")
	d.Assign("first", group, first)
	d.Assign("second", group, second)
	d.Attach(group, 1, g)

	for port := uint16(1); port <= limit; port++ {
		d.Forward(tcp(first.String(), dst, port, 443, 100, 0, 0x02))
		d.Receive(group, 1, tcp(dst, first.String(), 443, port, 500, 101, 0x12))
		select {
		case <-d.output:
		default:
			t.Fatalf("TCP handshake reply dropped for port %d", port)
		}
		d.Forward(tcp(first.String(), dst, port, 443, 101, 501, 0x10))
	}

	// Advance past the incomplete TCP flow timeout without closing the sessions.
	now = now.Add(3 * time.Minute)
	if got := d.Remaining(group, first); got != limit {
		t.Fatalf("first device has %d tracked flows, want %d", got, limit)
	}
	blocked := tcp(first.String(), dst, limit+1, 443, 100, 0, 0x02)
	sent := len(g.packets)
	d.Forward(blocked)
	if len(g.packets) != sent {
		t.Fatal("first device opened another flow at its limit")
	}

	d.Forward(tcp(second.String(), dst, limit+1, 443, 100, 0, 0x02))
	if len(g.packets) != sent+1 {
		t.Fatal("first device's flow limit blocked the second device")
	}
	if firstDrops, secondDrops := d.FlowLimitDrops(first, "first"), d.FlowLimitDrops(second, "second"); firstDrops != 1 || secondDrops != 0 {
		t.Fatalf("flow limit drops = %d and %d, want 1 and 0", firstDrops, secondDrops)
	}

	for _, session := range d.TakeSessions() {
		want := uint64(0)
		if session.DeviceID == "first" {
			want = 1
		}
		if session.FlowLimitDrops != want {
			t.Fatalf("session %s drops = %d, want %d", session.DeviceID, session.FlowLimitDrops, want)
		}
	}

	d.Assign("first", group, first)
	d.Forward(blocked)
	if len(g.packets) != sent+2 || d.Remaining(group, first) != 1 {
		t.Fatal("first device could not open a new flow after reassignment")
	}
	if got := d.FlowLimitDrops(first, "first"); got != 1 {
		t.Fatalf("flow limit drops after reassignment = %d, want 1", got)
	}
	d.Receive(group, 1, tcp(dst, second.String(), 443, limit+1, 500, 101, 0x12))
	select {
	case <-d.output:
	default:
		t.Fatal("reassigning the first device interrupted the second device's flow")
	}
}

func echo(src, dst string, kind byte, sequence uint16) []byte {
	b := udp(src, dst, 0)
	b[9] = 1
	for i := 20; i < 28; i++ {
		b[i] = 0
	}
	b[20] = kind
	binary.BigEndian.PutUint16(b[24:26], 42)
	binary.BigEndian.PutUint16(b[26:28], sequence)
	binary.BigEndian.PutUint16(b[22:24], checksum(b[20:]))
	b[10], b[11] = 0, 0
	binary.BigEndian.PutUint16(b[10:12], checksum(b[:20]))
	return b
}
func TestDrainWaitsForOutstandingEchoSequences(t *testing.T) {
	d := New()
	defer func() { _ = d.Close() }()
	ip := netip.MustParseAddr("10.1.0.2")
	d.Assign("d", "g", ip)
	d.Attach("g", 1, &fakeGateway{})
	d.Forward(echo(ip.String(), "8.8.8.8", 8, 1))
	d.Forward(echo(ip.String(), "8.8.8.8", 8, 2))
	d.BeginGroupDrain("g")
	d.Receive("g", 1, echo("8.8.8.8", ip.String(), 0, 1))
	if d.Remaining("g", ip) != 1 {
		t.Fatal("lost outstanding echo sequence")
	}
	d.Receive("g", 1, echo("8.8.8.8", ip.String(), 0, 2))
	if d.Remaining("g", ip) != 0 {
		t.Fatal("echo drain did not complete")
	}
}
