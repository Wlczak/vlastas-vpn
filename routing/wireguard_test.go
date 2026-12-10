package routing

import (
	"encoding/binary"
	"fmt"
	"github.com/Wlczak/vlastas-vpn/helpers"
	"github.com/Wlczak/vlastas-vpn/vpn"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// plainTUN is a test host on either end of the actual encrypted WireGuard path.
type plainTUN struct {
	out, in chan []byte
	done    chan struct{}
	events  chan tun.Event
	once    sync.Once
}

func newPlain() *plainTUN {
	p := &plainTUN{out: make(chan []byte, 16), in: make(chan []byte, 16), done: make(chan struct{}), events: make(chan tun.Event, 1)}
	p.events <- tun.EventUp
	return p
}
func (p *plainTUN) File() *os.File           { return nil }
func (p *plainTUN) Name() (string, error)    { return "test-host", nil }
func (p *plainTUN) MTU() (int, error)        { return 1420, nil }
func (p *plainTUN) BatchSize() int           { return 1 }
func (p *plainTUN) Events() <-chan tun.Event { return p.events }
func (p *plainTUN) Close() error             { p.once.Do(func() { close(p.done); close(p.events) }); return nil }
func (p *plainTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-p.done:
		return 0, os.ErrClosed
	case b := <-p.out:
		sizes[0] = copy(bufs[0][offset:], b)
		return 1, nil
	}
}
func (p *plainTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		select {
		case <-p.done:
			return 0, os.ErrClosed
		case p.in <- append([]byte(nil), b[offset:]...):
		}
	}
	return len(bufs), nil
}
func devicePort(t *testing.T, dev *device.Device) int {
	t.Helper()
	cfg, err := dev.IpcGet()
	if err != nil {
		t.Fatal("IPC read failed")
	}
	for _, line := range strings.Split(cfg, "\n") {
		if value, ok := strings.CutPrefix(line, "listen_port="); ok {
			port, _ := strconv.Atoi(value)
			return port
		}
	}
	t.Fatal("no listener port")
	return 0
}
func wireDevice(t *testing.T, p *plainTUN, key, peer, allowed, endpoint string) *device.Device {
	t.Helper()
	dev := device.NewDevice(p, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, ""))
	t.Cleanup(dev.Close)
	cfg := fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=%s\n", helpers.Base64tohex(key), helpers.Base64tohex(peer), allowed)
	if endpoint != "" {
		cfg += "endpoint=" + endpoint + "\n"
	}
	if err := dev.IpcSet(cfg); err != nil {
		t.Fatal("IPC configuration failed")
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	return dev
}
func waitPlain(t *testing.T, p *plainTUN) []byte {
	t.Helper()
	select {
	case b := <-p.in:
		return b
	case <-time.After(5 * time.Second):
		t.Fatal("encrypted packet did not arrive")
		return nil
	}
}
func TestEncryptedClientThroughSharedListenerAndUpstream(t *testing.T) {
	upstreamKey, _ := GenerateKey()
	upstreamPub, _ := PublicKey(upstreamKey)
	providerKey, _ := GenerateKey()
	providerPub, _ := PublicKey(providerKey)
	serverKey, _ := GenerateKey()
	serverPub, _ := PublicKey(serverKey)
	clientKey, _ := GenerateKey()
	clientPub, _ := PublicKey(clientKey)
	providerHost := newPlain()
	provider := wireDevice(t, providerHost, providerKey, upstreamPub, "10.64.0.2/32", "")
	providerPort := devicePort(t, provider)
	d := New()
	t.Cleanup(func() { _ = d.Close() })
	listener, err := Listen(d, serverKey, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(listener.Close)
	if err = listener.AddPeer(clientPub, "10.1.0.2"); err != nil {
		t.Fatal(err)
	}
	clientIP := netip.MustParseAddr("10.1.0.2")
	d.Assign("client", "", clientIP)
	gen := d.Generation()
	gateway, err := vpn.StartGroup(vpn.VpnConfig{UpPrivateKey: upstreamKey, UpPeerPublicKey: providerPub, UpInterfaceIp: "10.64.0.2", UpEndpoint: fmt.Sprintf("127.0.0.1:%d", providerPort), UpAllowedIP: "0.0.0.0/0", UpPersistentKeepaliveInterval: "25"}, func(p []byte) { d.Receive("group", gen, p) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gateway.Close)
	d.Attach("group", gen, gateway)
	clientHost := newPlain()
	_ = wireDevice(t, clientHost, clientKey, serverPub, "0.0.0.0/0", fmt.Sprintf("127.0.0.1:%d", devicePort(t, listener.dev)))
	clientHost.out <- udp("10.1.0.2", "8.8.8.8", 12345)
	firstPacketDeadline := time.Now().Add(time.Second)
	for {
		stats, err := listener.PeerStats()
		if err != nil {
			t.Fatal(err)
		}
		d.mu.Lock()
		buffered := len(d.devices[clientIP].initial) > 0
		d.mu.Unlock()
		if buffered && len(stats) == 1 && stats[0].PublicKey == clientPub && !stats[0].LastHandshake.IsZero() {
			break
		}
		if time.Now().After(firstPacketDeadline) {
			t.Fatal("unassigned peer did not report activity and buffer its first packet")
		}
		time.Sleep(time.Millisecond)
	}
	d.Assign("client", "group", clientIP)
	packet := waitPlain(t, providerHost)
	p, ok := parseIP(packet)
	if !ok || p.src.String() != "10.64.0.2" {
		t.Fatal("wrong encrypted upstream source")
	}
	providerHost.out <- response(packet)
	received := waitPlain(t, clientHost)
	p, ok = parseIP(received)
	if !ok || p.dst.String() != "10.1.0.2" || binary.BigEndian.Uint16(p.payload[2:4]) != 12345 {
		t.Fatal("wrong encrypted downstream reply")
	}
	measured := gateway.(*vpn.VpnGateway)
	deadline := time.Now().Add(time.Second)
	for {
		stats, err := measured.Stats()
		if err != nil {
			t.Fatal(err)
		}
		if stats.LastHandshake != nil && stats.ReceiveBytes > 0 && stats.TransmitBytes > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("upstream handshake/counters not reported")
		}
		time.Sleep(time.Millisecond)
	}
}
