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
	ID, Group      string
	Owner          string
	epoch          uint64
	draining       bool
	initial        []initialPacket
	flowLimitDrops uint64
	restored       bool
}
type initialPacket struct {
	bytes []byte
	at    time.Time
}

const (
	clientMTU          = 1420
	initialPacketLimit = 8
	initialPacketTTL   = 3 * time.Second
)

type route struct {
	relay               string
	session             *Session
	device, user, group string
	inflight            *sync.WaitGroup
	generation          uint64
	gateway             vpn.PacketGateway
	draining            bool
}
type queued struct {
	session      *Session
	device, user string
	bytes        []byte
	group        string
	generation   uint64
	ip           netip.Addr
	epoch        uint64
}
type Dispatcher struct {
	sessions      map[string]*Session
	dirtySessions map[string]*Session
	usage         map[usageKey]Usage
	flows         map[flowKey]*flow
	flowCounts    map[netip.Addr]int
	lastExpire    time.Time
	mu            sync.Mutex
	devices       map[netip.Addr]assignment
	groups        map[string]route
	generation    uint64
	fragments     reassembly
	output        chan queued
	done          chan struct{}
	events        chan tun.Event
	once          sync.Once
	now           func() time.Time
}

func New() *Dispatcher { return NewWithClock(time.Now) }
func NewWithClock(now func() time.Time) *Dispatcher {
	d := &Dispatcher{sessions: map[string]*Session{}, dirtySessions: map[string]*Session{}, usage: map[usageKey]Usage{}, flows: map[flowKey]*flow{}, flowCounts: map[netip.Addr]int{}, devices: map[netip.Addr]assignment{}, groups: map[string]route{}, output: make(chan queued, 256), done: make(chan struct{}), events: make(chan tun.Event, 1), now: now}
	d.events <- tun.EventUp
	return d
}
func (d *Dispatcher) Assign(id, group string, ip netip.Addr, owner ...string) {
	d.mu.Lock()
	previous := d.devices[ip]
	d.forget(ip)
	d.generation++
	uid := ""
	if len(owner) > 0 {
		uid = owner[0]
	}
	epoch := d.generation
	next := assignment{ID: id, Group: group, epoch: epoch, Owner: uid}
	if previous.ID == id {
		next.flowLimitDrops = previous.flowLimitDrops
	}
	if previous.Group != "" && previous.Group != group {
		reason := "destination_changed"
		if group == "" {
			reason = "disconnected"
		}
		d.endSession(previous.ID, d.now(), reason)
	}
	d.devices[ip] = next
	if g, ready := d.groups[group]; ready {
		d.touchSession(next, g, d.now(), false)
	}
	d.mu.Unlock()
	if group != "" && previous.ID == id && previous.Group == "" {
		now := d.now()
		for _, p := range previous.initial {
			if now.Sub(p.at) < initialPacketTTL {
				d.forward(p.bytes, epoch)
			}
		}
	}
}
func (d *Dispatcher) Revoke(ip netip.Addr) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.forget(ip)
	d.endSession(d.devices[ip].ID, d.now(), "disconnected")
	delete(d.devices, ip)
}
func (d *Dispatcher) Generation() uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.generation++
	return d.generation
}
func (d *Dispatcher) Attach(id string, generation uint64, g vpn.PacketGateway, relay ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	r := route{generation: generation, gateway: g, inflight: &sync.WaitGroup{}}
	if len(relay) != 0 {
		r.relay = relay[0]
	}
	d.groups[id] = r
	for ip, a := range d.devices {
		if a.Group != id {
			continue
		}
		if a.restored {
			a.restored = false
			d.devices[ip] = a
			if s := d.sessions[a.ID]; s != nil && (s.GroupID != id || s.Relay != r.relay) {
				d.endSession(a.ID, d.now(), "destination_changed")
			}
			continue
		}
		d.touchSession(a, r, d.now(), false)
	}
}
func (d *Dispatcher) Detach(id string, reason ...string) {
	d.mu.Lock()
	g := d.groups[id]
	delete(d.groups, id)
	for k, f := range d.flows {
		if f.group == id {
			d.removeFlow(k)
		}
	}
	for ip, a := range d.devices {
		if a.Group == id {
			if len(reason) != 0 {
				d.endSession(a.ID, d.now(), reason[0])
			}
			d.forget(ip)
		}
	}
	d.mu.Unlock()
	if g.inflight != nil {
		g.inflight.Wait()
	}
}
func (d *Dispatcher) Forward(b []byte) {
	d.forward(b, 0)
}
func (d *Dispatcher) forward(b []byte, epoch uint64) {
	g, packet, ok := d.prepare(b, epoch)
	if !ok {
		return
	}
	defer g.inflight.Done()
	if err := g.gateway.Send(packet); err == nil {
		d.mu.Lock()
		d.sessionTraffic(g.session, uint64(len(packet)), 0)
		d.recordUsage(g.device, g.user, g.group, uint64(len(packet)), 0)
		d.mu.Unlock()
	}
}
func (d *Dispatcher) prepare(b []byte, epoch uint64) (route, []byte, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, ok := d.fragments.add(b, "out", d.now())
	if !ok {
		return route{}, nil, false
	}
	p, ok := parseIP(b)
	if !ok {
		return route{}, nil, false
	}
	a, ok := d.devices[p.src]
	if !ok || (epoch != 0 && a.epoch != epoch) || netip.MustParsePrefix("10.1.0.0/24").Contains(p.dst) {
		return route{}, nil, false
	}
	if a.Group == "" && !a.draining && len(p.bytes) <= clientMTU {
		now := d.now()
		for len(a.initial) > 0 && now.Sub(a.initial[0].at) >= initialPacketTTL {
			a.initial[0] = initialPacket{}
			a.initial = a.initial[1:]
		}
		if len(a.initial) < initialPacketLimit {
			a.initial = append(a.initial, initialPacket{bytes: append([]byte(nil), p.bytes...), at: now})
			d.devices[p.src] = a
		}
		return route{}, nil, false
	}
	g, ok := d.groups[a.Group]
	if !ok {
		return route{}, nil, false
	}
	g.session = d.touchSession(a, g, d.now(), true)
	if !d.admit(p, a, g) {
		return route{}, nil, false
	}
	normalizeUDP(p)
	g.device, g.user, g.group = a.ID, a.Owner, a.Group
	g.inflight.Add(1)
	return g, b, true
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
	session, ok := d.reply(p, group, generation)
	if !ok {
		return
	}
	select {
	case <-d.done:
		return
	case d.output <- queued{session: session, device: a.ID, user: a.Owner, bytes: append([]byte(nil), b...), group: group, generation: generation, ip: p.dst, epoch: a.epoch}:
	default:
	}
}
func (d *Dispatcher) File() *os.File           { return nil }
func (d *Dispatcher) Name() (string, error)    { return "vvpn-shared", nil }
func (d *Dispatcher) MTU() (int, error)        { return clientMTU, nil }
func (d *Dispatcher) BatchSize() int           { return 1 }
func (d *Dispatcher) Events() <-chan tun.Event { return d.events }
func (d *Dispatcher) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		select {
		case <-d.done:
			return 0, os.ErrClosed
		case p := <-d.output:
			d.mu.Lock()
			g, ok := d.groups[p.group]
			a, exists := d.devices[p.ip]
			valid := ok && exists && g.generation == p.generation && a.Group == p.group && a.epoch == p.epoch
			if valid {
				d.sessionTraffic(p.session, 0, uint64(len(p.bytes)))
				d.recordUsage(p.device, p.user, p.group, 0, uint64(len(p.bytes)))
			}
			d.mu.Unlock()
			if !valid {
				continue
			}
			if len(bufs) == 0 || len(sizes) == 0 || offset < 0 || len(bufs[0])-offset < len(p.bytes) {
				return 0, io.ErrShortBuffer
			}
			sizes[0] = copy(bufs[0][offset:], p.bytes)
			return 1, nil
		}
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
