package routing

import (
	"encoding/binary"
	"net/netip"
	"time"
)

type packet struct {
	bytes    []byte
	src, dst netip.Addr
	proto    byte
	payload  []byte
}

func parseIP(b []byte) (packet, bool) {
	if len(b) < 20 || b[0]>>4 != 4 {
		return packet{}, false
	}
	h := int(b[0]&15) * 4
	n := int(binary.BigEndian.Uint16(b[2:4]))
	if h < 20 || h > len(b) || n < h || n > len(b) {
		return packet{}, false
	}
	if checksum(b[:h]) != 0 {
		return packet{}, false
	}
	return packet{b[:n], netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20])), b[9], b[h:n]}, true
}
func checksum(b []byte) uint16 {
	var sum uint32
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) > 0 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	return ^uint16(sum)
}

type fragmentKey struct {
	src, dst netip.Addr
	id       uint16
	proto    byte
	scope    string
}
type fragment struct {
	header  []byte
	pieces  map[int][]byte
	end     int
	created time.Time
	size    int
}
type reassembly struct {
	entries map[fragmentKey]*fragment
	size    int
}

// add accepts non-overlapping fragments only, with bounded memory and lifetime.
func (r *reassembly) add(b []byte, scope string, now time.Time) ([]byte, bool) {
	p, ok := parseIP(b)
	if !ok {
		return nil, false
	}
	flags := binary.BigEndian.Uint16(b[6:8])
	if flags&0x8000 != 0 {
		return nil, false
	}
	if flags&0x3fff == 0 {
		return p.bytes, true
	}
	if flags&0x4000 != 0 {
		return nil, false
	}
	if r.entries == nil {
		r.entries = map[fragmentKey]*fragment{}
	}
	for k, f := range r.entries {
		if now.Sub(f.created) >= 10*time.Second {
			r.size -= f.size
			delete(r.entries, k)
		}
	}
	k := fragmentKey{p.src, p.dst, binary.BigEndian.Uint16(b[4:6]), p.proto, scope}
	f := r.entries[k]
	drop := func() ([]byte, bool) {
		if f != nil {
			r.size -= f.size
			delete(r.entries, k)
		}
		return nil, false
	}
	off := int(flags&0x1fff) * 8
	end := off + len(p.payload)
	more := flags&0x2000 != 0
	if len(p.payload) == 0 || end > 65515 || (more && len(p.payload)%8 != 0) {
		return drop()
	}
	if f == nil {
		if len(r.entries) >= 256 {
			return nil, false
		}
		f = &fragment{pieces: map[int][]byte{}, end: -1, created: now}
		r.entries[k] = f
	}
	for start, part := range f.pieces {
		if off < start+len(part) && start < end {
			return drop()
		}
	}
	if (f.end >= 0 && end > f.end) || (!more && f.end >= 0 && f.end != end) {
		return drop()
	}
	if !more {
		f.end = end
		for start, part := range f.pieces {
			if start+len(part) > end {
				return drop()
			}
		}
	}
	if r.size+len(p.payload) > 4<<20 {
		return drop()
	}
	if off == 0 {
		f.header = append([]byte(nil), b[:int(b[0]&15)*4]...)
	}
	f.pieces[off] = append([]byte(nil), p.payload...)
	f.size += len(p.payload)
	r.size += len(p.payload)
	if f.header == nil || f.end < 0 {
		return nil, false
	}
	if f.end+len(f.header) > 65535 {
		return drop()
	}
	pos := 0
	for pos < f.end {
		part := f.pieces[pos]
		if len(part) == 0 {
			return nil, false
		}
		pos += len(part)
	}
	out := make([]byte, len(f.header)+f.end)
	copy(out, f.header)
	for start, part := range f.pieces {
		copy(out[len(f.header)+start:], part)
	}
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	binary.BigEndian.PutUint16(out[6:8], 0)
	out[10], out[11] = 0, 0
	binary.BigEndian.PutUint16(out[10:12], checksum(out[:len(f.header)]))
	r.size -= f.size
	delete(r.entries, k)
	return out, true
}
