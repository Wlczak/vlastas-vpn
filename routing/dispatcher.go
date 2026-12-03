// Package routing connects a single downstream WireGuard device to isolated
// upstream stacks. No plaintext packet has a fallback route to the host network.
package routing

import (
	"fmt"
	"github.com/Wlczak/vlastas-vpn/vpn"
	"golang.zx2c4.com/wireguard/tun"
	"io"
	"net/netip"
	"os"
	"sync"
	"time"
)

type assignment struct {
	ID, Group string
	draining  bool
}
type route struct {
	generation uint64
	gateway    vpn.PacketGateway
	draining   bool
}
type Dispatcher struct {
	mu         sync.Mutex
	devices    map[netip.Addr]assignment
	groups     map[string]route
	generation uint64
	fragments  reassembly
	output     chan []byte
	done       chan struct{}
	events     chan tun.Event
	once       sync.Once
	now        func() time.Time
}

func New() *Dispatcher {
	d := &Dispatcher{devices: map[netip.Addr]assignment{}, groups: map[string]route{}, output: make(chan []byte, 256), done: make(chan struct{}), events: make(chan tun.Event, 1), now: time.Now}
	d.events <- tun.EventUp
	return d
}
func (d *Dispatcher) Assign(id, group string, ip netip.Addr) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.devices[ip] = assignment{ID: id, Group: group}
}
func (d *Dispatcher) Revoke(ip netip.Addr) { d.mu.Lock(); defer d.mu.Unlock(); delete(d.devices, ip) }
func (d *Dispatcher) Generation() uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.generation++
	return d.generation
}
func (d *Dispatcher) Attach(id string, generation uint64, g vpn.PacketGateway) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.groups[id] = route{generation: generation, gateway: g}
}
func (d *Dispatcher) Detach(id string) { d.mu.Lock(); defer d.mu.Unlock(); delete(d.groups, id) }
func (d *Dispatcher) Forward(b []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, ok := d.fragments.add(b, "out", d.now())
	if !ok {
		return
	}
	p, ok := parseIP(b)
	if !ok {
		return
	}
	a, ok := d.devices[p.src]
	if !ok {
		return
	}
	g, ok := d.groups[a.Group]
	if !ok {
		return
	}
	if netip.MustParsePrefix("10.1.0.0/24").Contains(p.dst) {
		return
	}
	_ = g.gateway.Send(b)
}
func (d *Dispatcher) Receive(group string, generation uint64, b []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	g, ok := d.groups[group]
	if !ok || g.generation != generation {
		return
	}
	b, ok = d.fragments.add(b, fmt.Sprintf("%s/%d", group, generation), d.now())
	if !ok {
		return
	}
	p, ok := parseIP(b)
	if !ok {
		return
	}
	a, ok := d.devices[p.dst]
	if !ok || a.Group != group {
		return
	}
	select {
	case <-d.done:
		return
	case d.output <- append([]byte(nil), b...):
	default:
	}
}
func (d *Dispatcher) File() *os.File           { return nil }
func (d *Dispatcher) Name() (string, error)    { return "vvpn-shared", nil }
func (d *Dispatcher) MTU() (int, error)        { return 1420, nil }
func (d *Dispatcher) BatchSize() int           { return 1 }
func (d *Dispatcher) Events() <-chan tun.Event { return d.events }
func (d *Dispatcher) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-d.done:
		return 0, os.ErrClosed
	case p := <-d.output:
		if len(bufs) == 0 || len(sizes) == 0 || offset < 0 || len(bufs[0])-offset < len(p) {
			return 0, io.ErrShortBuffer
		}
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	}
}
func (d *Dispatcher) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-d.done:
		return 0, os.ErrClosed
	default:
	}
	for _, b := range bufs {
		if offset < 0 || offset > len(b) {
			return 0, io.ErrShortBuffer
		}
		d.Forward(b[offset:])
	}
	return len(bufs), nil
}
func (d *Dispatcher) Close() error { d.once.Do(func() { close(d.done); close(d.events) }); return nil }
