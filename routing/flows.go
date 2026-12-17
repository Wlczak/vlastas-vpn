package routing

import (
	"encoding/binary"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcpconntrack"
	"net/netip"
	"time"
)

type flowKey struct {
	src, dst netip.Addr
	sp, dp   uint16
	proto    byte
}

func (k flowKey) reverse() flowKey { return flowKey{k.dst, k.src, k.dp, k.sp, k.proto} }

type flow struct {
	session    *Session
	group      string
	generation uint64
	last       time.Time
	tcp        tcpconntrack.TCB
}

func transport(p packet) (flowKey, bool) {
	k := flowKey{src: p.src, dst: p.dst, proto: p.proto}
	b := p.payload
	switch p.proto {
	case 6:
		if len(b) < 20 || int(b[12]>>4)*4 < 20 || int(b[12]>>4)*4 > len(b) {
			return k, false
		}
	case 17:
		if len(b) < 8 || int(binary.BigEndian.Uint16(b[4:6])) != len(b) {
			return k, false
		}
	case 1:
		if len(b) < 8 || checksum(b) != 0 || (b[0] != 8 && b[0] != 0) || b[1] != 0 {
			return k, false
		}
		k.sp = binary.BigEndian.Uint16(b[4:6])
		k.dp = binary.BigEndian.Uint16(b[6:8])
		return k, true
	default:
		return k, false
	}
	if p.proto == 6 || binary.BigEndian.Uint16(b[6:8]) != 0 {
		pseudo := make([]byte, 12+len(b))
		s := p.src.As4()
		dst := p.dst.As4()
		copy(pseudo, s[:])
		copy(pseudo[4:], dst[:])
		pseudo[9] = p.proto
		binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(b)))
		copy(pseudo[12:], b)
		if checksum(pseudo) != 0 {
			return k, false
		}
	}
	k.sp = binary.BigEndian.Uint16(b[:2])
	k.dp = binary.BigEndian.Uint16(b[2:4])
	return k, true
}
func (d *Dispatcher) expire(now time.Time) {
	if !d.lastExpire.IsZero() && now.Sub(d.lastExpire) < time.Second {
		return
	}
	d.lastExpire = now
	for k, f := range d.flows {
		ttl := 10 * time.Second
		switch k.proto {
		case 6:
			ttl = 120 * time.Second
			if f.tcp.State() == tcpconntrack.ResultAlive {
				ttl = 5 * 24 * time.Hour
			}
		case 1:
			ttl = 5 * time.Second
		}
		if now.Sub(f.last) >= ttl {
			d.removeFlow(k)
		}
	}
}
func (d *Dispatcher) admit(p packet, a assignment, g route) bool {
	now := d.now()
	d.expire(now)
	k, ok := transport(p)
	if !ok {
		return false
	}
	f := d.flows[k]
	if f == nil {
		if a.draining || g.draining || len(d.flows) >= 65536 {
			return false
		}
		if p.proto == 6 && p.payload[13]&0x17 != 0x02 {
			return false
		}
		if p.proto == 1 && p.payload[0] != 8 {
			return false
		}
		if d.flowCounts[p.src] >= 4096 {
			a.flowLimitDrops++
			if g.session != nil {
				g.session.FlowLimitDrops++
				d.markSession(g.session)
			}
			d.devices[p.src] = a
			return false
		}
		f = &flow{group: a.Group, generation: g.generation, last: now}
		if p.proto == 6 {
			f.tcp.Init(header.TCP(p.payload), len(p.payload)-int(p.payload[12]>>4)*4)
		}
		d.flows[k] = f
		d.flowCounts[k.src]++
	} else {
		if f.group != a.Group || f.generation != g.generation {
			return false
		}
		if p.proto == 6 {
			result := f.tcp.UpdateStateOriginal(header.TCP(p.payload), len(p.payload)-int(p.payload[12]>>4)*4)
			if result == tcpconntrack.ResultDrop {
				return false
			}
			if result >= tcpconntrack.ResultReset {
				d.removeFlow(k)
			}
		}
	}
	f.session = g.session
	f.last = now
	return true
}
func (d *Dispatcher) FlowLimitDrops(ip netip.Addr, id string) uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	a := d.devices[ip]
	if a.ID != id {
		return 0
	}
	return a.flowLimitDrops
}

func (d *Dispatcher) reply(p packet, group string, generation uint64) (*Session, bool) {
	now := d.now()
	d.expire(now)
	// ICMP errors quote the original, pre-NAT IP header and at least 8 bytes.
	if p.proto == 1 && len(p.payload) >= 8 && (p.payload[0] == 3 || p.payload[0] == 11 || p.payload[0] == 12) {
		if checksum(p.payload) != 0 {
			return nil, false
		}
		b := p.payload[8:]
		if len(b) < 28 || b[0]>>4 != 4 {
			return nil, false
		}
		h := int(b[0]&15) * 4
		if h < 20 || len(b) < h+8 {
			return nil, false
		}
		k := flowKey{src: netip.AddrFrom4([4]byte(b[12:16])), dst: netip.AddrFrom4([4]byte(b[16:20])), proto: b[9]}
		if k.src != p.dst {
			return nil, false
		}
		if k.proto == 1 {
			k.sp = binary.BigEndian.Uint16(b[h+4 : h+6])
			k.dp = binary.BigEndian.Uint16(b[h+6 : h+8])
		} else {
			k.sp = binary.BigEndian.Uint16(b[h : h+2])
			k.dp = binary.BigEndian.Uint16(b[h+2 : h+4])
		}
		f := d.flows[k]
		if f == nil || f.group != group || f.generation != generation {
			return nil, false
		}
		return f.session, true
	}
	k, ok := transport(p)
	if !ok {
		return nil, false
	}
	if p.proto == 1 {
		if p.payload[0] != 0 {
			return nil, false
		}
		k = flowKey{src: p.dst, dst: p.src, sp: k.sp, dp: k.dp, proto: 1}
	} else {
		k = k.reverse()
	}
	f := d.flows[k]
	if f == nil || f.group != group || f.generation != generation {
		return nil, false
	}
	if p.proto == 6 {
		result := f.tcp.UpdateStateReply(header.TCP(p.payload), len(p.payload)-int(p.payload[12]>>4)*4)
		if result == tcpconntrack.ResultDrop {
			return nil, false
		}
		if result >= tcpconntrack.ResultReset {
			d.removeFlow(k)
		}
	}
	if p.proto == 1 {
		d.removeFlow(k)
	}
	f.last = now
	return f.session, true
}
func (d *Dispatcher) BeginGroupDrain(group string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	g, ok := d.groups[group]
	if ok {
		g.draining = true
		d.groups[group] = g
	}
}
func (d *Dispatcher) BeginDeviceDrain(ip netip.Addr) {
	d.mu.Lock()
	defer d.mu.Unlock()
	a, ok := d.devices[ip]
	if ok {
		a.draining = true
		d.devices[ip] = a
	}
}
func (d *Dispatcher) Remaining(group string, ip netip.Addr) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.expire(d.now())
	n := 0
	for k, f := range d.flows {
		if f.group == group && (!ip.IsValid() || k.src == ip) {
			n++
		}
	}
	return n
}
func (d *Dispatcher) forget(ip netip.Addr) {
	for k := range d.flows {
		if k.src == ip {
			d.removeFlow(k)
		}
	}
	for k, f := range d.fragments.entries {
		if k.src == ip || k.dst == ip {
			d.fragments.size -= f.size
			delete(d.fragments.entries, k)
		}
	}
}

// Netstack NAT updates UDP checksums incrementally, including a disabled (zero)
// checksum. Supply a valid checksum before NAT without changing its rules.
func normalizeUDP(p packet) {
	if p.proto != 17 || len(p.payload) < 8 || binary.BigEndian.Uint16(p.payload[6:8]) != 0 {
		return
	}
	pseudo := make([]byte, 12+len(p.payload))
	s := p.src.As4()
	dst := p.dst.As4()
	copy(pseudo, s[:])
	copy(pseudo[4:], dst[:])
	pseudo[9] = 17
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(p.payload)))
	copy(pseudo[12:], p.payload)
	sum := checksum(pseudo)
	if sum == 0 {
		sum = 65535
	}
	binary.BigEndian.PutUint16(p.payload[6:8], sum)
}

func (d *Dispatcher) removeFlow(k flowKey) {
	if _, ok := d.flows[k]; ok {
		delete(d.flows, k)
		d.flowCounts[k.src]--
		if d.flowCounts[k.src] == 0 {
			delete(d.flowCounts, k.src)
		}
	}
}
