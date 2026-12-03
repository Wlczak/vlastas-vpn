package routing

import (
	"encoding/binary"
	"github.com/Wlczak/vlastas-vpn/routertun"
	"golang.zx2c4.com/wireguard/tun"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type natGateway struct {
	r    *routertun.Router
	once sync.Once
}

func (g *natGateway) Send(p []byte) error { _, err := g.r.Down.TUN.Write([][]byte{p}, 0); return err }
func (g *natGateway) Close() {
	g.once.Do(func() { _ = g.r.Down.TUN.Close(); _ = g.r.Up.TUN.Close(); g.r.Close() })
}
func newNAT(t *testing.T, ip string) *natGateway {
	t.Helper()
	r := routertun.New()
	up, err := r.CreateInterface(1, netip.MustParseAddr(ip), 32, 1420, true)
	if err != nil {
		t.Fatal(err)
	}
	down, err := r.CreateInterface(2, netip.MustParseAddr("10.1.0.1"), 24, 1420, false)
	if err != nil {
		t.Fatal(err)
	}
	r.Up, r.Down = up, down
	if err = r.EnableForwarding(); err != nil {
		t.Fatal(err)
	}
	if err = r.EnableNAT(netip.MustParsePrefix("10.1.0.0/24"), netip.MustParseAddr(ip)); err != nil {
		t.Fatal(err)
	}
	g := &natGateway{r: r}
	t.Cleanup(g.Close)
	return g
}
func readPacket(t *testing.T, dev tun.Device) []byte {
	t.Helper()
	type result struct {
		p   []byte
		err error
	}
	out := make(chan result, 1)
	go func() {
		b := make([]byte, 65535)
		sizes := make([]int, 1)
		_, err := dev.Read([][]byte{b}, sizes, 0)
		out <- result{b[:sizes[0]], err}
	}()
	select {
	case v := <-out:
		if v.err != nil {
			t.Fatal(v.err)
		}
		return v.p
	case <-time.After(2 * time.Second):
		_ = dev.Close()
		t.Fatal("packet did not arrive")
		return nil
	}
}
func roundTrip(t *testing.T, d *Dispatcher, g *natGateway, group string, generation uint64, client, upstream string, port uint16) {
	t.Helper()
	d.Forward(udp(client, "8.8.8.8", port))
	out := readPacket(t, g.r.Up.TUN)
	p, ok := parseIP(out)
	if !ok || p.src.String() != upstream || p.dst.String() != "8.8.8.8" {
		t.Fatalf("wrong NAT output: %+v", p)
	}
	reply := response(out)
	if _, err := g.r.Up.TUN.Write([][]byte{reply}, 0); err != nil {
		t.Fatal(err)
	}
	returned := readPacket(t, g.r.Down.TUN)
	p, ok = parseIP(returned)
	if !ok || p.dst.String() != client || binary.BigEndian.Uint16(p.payload[2:4]) != port {
		t.Fatalf("wrong reverse NAT: %+v", p)
	}
	d.Receive(group, generation, returned)
	received := readPacket(t, d)
	p, ok = parseIP(received)
	if !ok || p.dst.String() != client {
		t.Fatal("shared listener received wrong reply")
	}
}
func TestSharedDispatcherThroughIndependentNATStacks(t *testing.T) {
	d := New()
	defer func() { _ = d.Close() }()
	br, au := newNAT(t, "10.64.0.2"), newNAT(t, "10.64.0.3")
	d.Assign("one", "br", netip.MustParseAddr("10.1.0.2"))
	d.Assign("two", "au", netip.MustParseAddr("10.1.0.3"))
	d.Attach("br", 1, br)
	d.Attach("au", 2, au)
	roundTrip(t, d, br, "br", 1, "10.1.0.2", "10.64.0.2", 1000)
	roundTrip(t, d, au, "au", 2, "10.1.0.3", "10.64.0.3", 1000)
	d.BeginGroupDrain("br")
	d.Detach("br")
	br.Close()
	replacement := newNAT(t, "10.64.0.2")
	d.Attach("br", 3, replacement)
	roundTrip(t, d, replacement, "br", 3, "10.1.0.2", "10.64.0.2", 1001)
	roundTrip(t, d, au, "au", 2, "10.1.0.3", "10.64.0.3", 1001)
	d.BeginDeviceDrain(netip.MustParseAddr("10.1.0.2"))
	d.Assign("one", "au", netip.MustParseAddr("10.1.0.2"))
	roundTrip(t, d, au, "au", 2, "10.1.0.2", "10.64.0.3", 1002)
}
