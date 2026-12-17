package routing

import (
	"crypto/rand"
	"net/netip"
	"time"
)

const SessionIdle = 15 * time.Minute

type Session struct {
	ID             string     `json:"id"`
	DeviceID       string     `json:"device_id"`
	UserID         string     `json:"user_id"`
	GroupID        string     `json:"group_id"`
	Relay          string     `json:"relay"`
	StartedAt      time.Time  `json:"started_at"`
	LastActivity   time.Time  `json:"last_activity"`
	EndedAt        *time.Time `json:"ended_at,omitempty"`
	EndReason      string     `json:"end_reason,omitempty"`
	Upload         uint64     `json:"upload"`
	Download       uint64     `json:"download"`
	FlowLimitDrops uint64     `json:"flow_limit_drops"`
	Revision       uint64     `json:"-"`
}

func (d *Dispatcher) RestoreSessions(sessions []Session) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, s := range sessions {
		d.sessions[s.DeviceID] = &s
	}
}

// RestoreAssignments defers new sessions on boot until the peer actually returns.
func (d *Dispatcher) RestoreAssignments() {
	d.mu.Lock()
	defer d.mu.Unlock()
	assigned := make(map[string]bool)
	for ip, a := range d.devices {
		a.restored = true
		d.devices[ip] = a
		assigned[a.ID] = a.Group != ""
	}
	for id := range d.sessions {
		if !assigned[id] {
			d.endSession(id, d.now(), "disconnected")
		}
	}
}

func (d *Dispatcher) touchSession(a assignment, g route, now time.Time, activity bool) *Session {
	s := d.sessions[a.ID]
	if s != nil && (s.GroupID != a.Group || s.Relay != g.relay) {
		d.endSession(a.ID, now, "destination_changed")
		s = nil
	}
	if s != nil && !now.Before(s.LastActivity.Add(SessionIdle)) {
		d.endSession(a.ID, s.LastActivity.Add(SessionIdle), "offline")
		s = nil
	}
	if s == nil {
		s = &Session{ID: rand.Text(), DeviceID: a.ID, UserID: a.Owner, GroupID: a.Group,
			Relay: g.relay, StartedAt: now, LastActivity: now}
		d.sessions[a.ID] = s
		d.markSession(s)
	} else if activity && now.After(s.LastActivity) {
		s.LastActivity = now
		d.markSession(s)
	}
	return s
}

func (d *Dispatcher) endSession(device string, at time.Time, reason string) {
	if s := d.sessions[device]; s != nil {
		if deadline := s.LastActivity.Add(SessionIdle); !at.Before(deadline) {
			at, reason = deadline, "offline"
		}
		s.EndedAt, s.EndReason = &at, reason
		d.markSession(s)
		delete(d.sessions, device)
	}
}

func (d *Dispatcher) markSession(s *Session) {
	s.Revision++
	d.dirtySessions[s.ID] = s
}

func (d *Dispatcher) PeerActivity(ip netip.Addr, id string, at time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	a, ok := d.devices[ip]
	if g, ready := d.groups[a.Group]; ok && a.ID == id && ready {
		d.touchSession(a, g, at, true)
	}
}

func (d *Dispatcher) TakeSessions() []Session {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	for id, s := range d.sessions {
		if deadline := s.LastActivity.Add(SessionIdle); !now.Before(deadline) {
			d.endSession(id, deadline, "offline")
		}
	}
	out := make([]Session, 0, len(d.dirtySessions))
	for _, s := range d.dirtySessions {
		out = append(out, *s)
	}
	clear(d.dirtySessions)
	return out
}

func (d *Dispatcher) sessionTraffic(s *Session, upload, download uint64) {
	if s != nil {
		s.Upload += upload
		s.Download += download
		d.markSession(s)
	}
}
