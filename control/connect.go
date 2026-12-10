package control

import (
	"math/rand/v2"
	"strings"

	"github.com/Wlczak/vlastas-vpn/storage"
)

// ConnectDevice finds an upstream and queues the device assignment together.
func (a *Access) ConnectDevice(id, country, hostname string) (storage.Operation, error) {
	u, done, err := a.lock(false)
	defer done()
	if err != nil {
		return storage.Operation{}, err
	}
	if err = a.deviceOwner(u, id); err != nil {
		return storage.Operation{}, err
	}
	return a.m.connectDevice(id, country, hostname, u.ID)
}

func (m *Manager) connectDevice(did, country, hostname, actor string) (storage.Operation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var zero storage.Operation
	if err := m.mutable(); err != nil {
		return zero, err
	}
	d, err := m.device(did)
	if err != nil {
		return zero, err
	}
	if m.blocked[did] || m.revoking[did] {
		return zero, bad(409, "This device is no longer available.")
	}
	preference := normalizePreference(storage.LocationPreference{Country: country, Hostname: hostname})
	country, hostname = preference.Country, preference.Hostname
	catalog := m.catalog.View()
	var relays []string
	for _, relay := range catalog.Locations {
		if (hostname != "" && relay.Hostname == hostname) ||
			(hostname == "" && (country == "" || strings.EqualFold(country, relay.CountryCode))) {
			relays = append(relays, relay.Hostname)
		}
	}
	matches := func(location string) bool {
		if hostname == "" && country == "" {
			return location != ""
		}
		if hostname != "" && location == hostname {
			return true
		}
		for _, relay := range relays {
			if relay == location {
				return true
			}
		}
		return false
	}
	for _, op := range m.s.Operations {
		if op.DeviceID == did && pending(op) {
			if op.Kind == "connect" && op.ActorID == actor {
				g, _ := m.group(op.Target)
				if matches(g.Location) {
					return op, nil
				}
			}
			return zero, bad(409, "This device is still changing connections. Try again shortly.")
		}
	}
	var target string
	for _, g := range m.s.Groups {
		r := m.running[g.ID]
		if g.Enabled && r != nil && r.phase == "connected" && matches(r.applied) && m.canAcceptConnect(g.ID) {
			if target == "" || g.ID == d.GroupID {
				target = g.ID
			}
		}
	}
	if m.busy(d.GroupID) {
		for _, op := range m.s.Operations {
			if op.Kind == "location" && op.GroupID == d.GroupID && op.ActorID == actor && pending(op) && matches(op.Target) {
				return op, nil
			}
		}
		return zero, bad(409, "This device is still changing connections. Try again shortly.")
	}
	s := clone(m.s)
	if target == "" {
		// Share a startup already in progress, including one requested by another phone.
		for _, g := range s.Groups {
			r := m.running[g.ID]
			if g.Enabled && r != nil && r.phase == "starting" && matches(g.Location) {
				target = g.ID
				break
			}
		}
	}
	if target == "" {
		if len(relays) == 0 {
			if catalog.FetchedAt.IsZero() {
				return zero, bad(503, "Locations are temporarily unavailable. Try again shortly.")
			}
			return zero, bad(409, "No servers are available for this location. Choose another location.")
		}
		credential := m.availableCredential()
		location := relays[rand.IntN(len(relays))]
		if credential == "" {
			// A phone can change its own exclusive connection even with a full pool.
			g, _ := m.group(d.GroupID)
			exclusive := g.ID != "" && g.OwnerID == actor
			for _, member := range s.Devices {
				if member.GroupID == g.ID && member.ID != did {
					exclusive = false
					break
				}
			}
			if !exclusive {
				return zero, bad(409, "This location is busy. Choose another location or try again shortly.")
			}
			d.LocationPreference = preference
			return m.groupActionLocked(g.ID, "location", location, actor, &d)
		}
		target = m.stageAutomaticGroup(&s, credential, location, actor)
	}
	for i := range s.Devices {
		if s.Devices[i].ID == did {
			s.Devices[i].LocationPreference = preference
			s.Devices[i].AutoConnectPaused = false
		}
	}
	return m.queueConnect(s, d, target, actor, false)
}

func (m *Manager) availableCredential() string {
	used := make(map[string]bool)
	for _, g := range m.s.Groups {
		used[g.CredentialID] = true
	}
	for _, c := range m.s.Credentials {
		if !used[c.ID] {
			return c.ID
		}
	}
	return ""
}

func (m *Manager) stageAutomaticGroup(s *storage.Snapshot, credential, location, actor string) string {
	now := m.now()
	g := storage.Group{ID: id(), Name: location, CredentialID: credential, Location: location, Enabled: true,
		OwnerID: actor, Automatic: true, CreatedAt: now, OwnedSince: now, OwnerActivity: now, LastActivity: now}
	s.Groups = append(s.Groups, g)
	s.Operations = append(s.Operations, storage.Operation{ID: id(), Kind: "start", GroupID: g.ID, Phase: "starting", ActorID: actor})
	return g.ID
}

func (m *Manager) queueConnect(s storage.Snapshot, d storage.Device, target, actor string, automatic bool) (storage.Operation, error) {
	phase := "waiting"
	if r := m.running[target]; r != nil && r.phase == "connected" {
		if target == d.GroupID || (automatic && d.GroupID == "") {
			phase = "completed"
			m.setAssignment(&s, d, target)
		}
	}
	op := storage.Operation{ID: id(), Kind: "connect", DeviceID: d.ID, GroupID: d.GroupID, Target: target, Phase: phase,
		ActorID: actor, ResourceName: d.Name, CreatedAt: m.now()}
	s.Operations = append(s.Operations, op)
	if err := m.commit(s); err != nil {
		return storage.Operation{}, err
	}
	if phase == "completed" && d.GroupID == "" {
		m.applyAssignment(d, target)
	}
	if m.running[target] == nil {
		m.running[target] = &runtime{phase: "starting"}
	}
	return op, nil
}

func (m *Manager) canAcceptConnect(gid string) bool {
	for _, op := range m.s.Operations {
		if pending(op) && (op.GroupID == gid || (op.Kind == "move" && op.Target == gid)) {
			return false
		}
	}
	return true
}

func (m *Manager) advanceConnect(i int, o storage.Operation) {
	d, err := m.device(o.DeviceID)
	if err != nil || m.blocked[o.DeviceID] || m.revoking[o.DeviceID] {
		m.transition(i, "failed", "This device is no longer available.")
		return
	}
	r := m.running[o.Target]
	if r != nil && (r.phase == "draining" || r.phase == "stopping" || r.phase == "starting") {
		return
	}
	if r == nil || r.phase != "connected" {
		s := clone(m.s)
		s.Operations[i].Phase = "failed"
		s.Operations[i].Error = "Could not start this location. Try again or choose another location."
		for _, op := range s.Operations {
			if op.Kind == "connect" && op.Target == o.Target && pending(op) {
				_ = m.commit(s)
				return
			}
		}
		cleanup := m.queueEmptyGroupCleanup(&s, o.Target, o.ActorID, true)
		if m.commit(s) == nil && cleanup && r != nil {
			r.phase = "stopping"
		}
		return
	}
	if d.GroupID == o.Target {
		m.transition(i, "completed", "")
		return
	}
	if d.GroupID == "" {
		s := clone(m.s)
		m.setAssignment(&s, d, o.Target)
		s.Operations[i].Phase = "completed"
		if m.commit(s) == nil {
			m.applyAssignment(d, o.Target)
		}
		return
	}
	m.beginConnectDrain(i, d)
}

// The caller commits removal and detachment together so a new device cannot join
// an empty group while its credential is being released.
func (m *Manager) queueEmptyGroupCleanup(s *storage.Snapshot, gid, actor string, automaticOnly bool) bool {
	if gid == "" {
		return false
	}
	for _, member := range s.Devices {
		if member.GroupID == gid {
			return false
		}
	}
	for i := range s.Groups {
		g := &s.Groups[i]
		if g.ID == gid && (!automaticOnly || g.Automatic) {
			g.Enabled = false
			s.Operations = append(s.Operations, storage.Operation{
				ID: id(), Kind: "delete", GroupID: gid, Phase: "stopping",
				ActorID: actor, ResourceName: g.Name, CreatedAt: m.now(),
			})
			return true
		}
	}
	return false
}
