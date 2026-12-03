package control

import (
	"github.com/Wlczak/vlastas-vpn/storage"
	"net/netip"
	"time"
)

const ActiveWindow = 3 * time.Minute

func claimAt(g storage.Group) time.Time {
	inactive := g.OwnerActivity
	if inactive.IsZero() {
		inactive = g.OwnedSince
	}
	inactive = inactive.Add(ActiveWindow)
	tenure := g.OwnedSince.Add(24 * time.Hour)
	if tenure.Before(inactive) {
		return tenure
	}
	return inactive
}
func (m *Manager) cleanupTimeout() time.Duration {
	minutes, err := time.ParseDuration(m.s.Settings["cleanup_timeout"])
	if err != nil {
		return 15 * time.Minute
	}
	return minutes
}
func (m *Manager) foreignActive(group, actor string) bool {
	for _, d := range m.s.Devices {
		if d.GroupID == group && d.OwnerID != actor && !m.blocked[d.ID] {
			seen := m.activity[d.ID]
			if !seen.IsZero() && m.now().Sub(seen) < ActiveWindow {
				return true
			}
		}
	}
	return false
}
func (a *Access) Claim(gid string, force bool) (storage.Group, error) {
	u, done, err := a.lock(false)
	defer done()
	if err != nil {
		return storage.Group{}, err
	}
	if force && u.Role != "admin" {
		return storage.Group{}, bad(403, "administrator required for force")
	}
	if err = a.m.sampleActivity(); err != nil {
		return storage.Group{}, err
	}
	m := a.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if err = m.mutable(); err != nil {
		return storage.Group{}, err
	}
	g, err := m.group(gid)
	if err != nil {
		return g, err
	}
	if m.busy(gid) {
		return g, bad(409, "connection has a pending operation")
	}
	if g.OwnerID == u.ID {
		return g, bad(409, "connection already owned; tenure cannot be renewed")
	}
	member := false
	for _, d := range m.s.Devices {
		if d.GroupID == gid && d.OwnerID == u.ID {
			member = true
		}
	}
	if !member && (u.Role != "admin" || !force) {
		return g, bad(403, "assign one of your devices before claiming")
	}
	if m.now().Before(claimAt(g)) && !force {
		return g, bad(409, "connection is not yet claimable")
	}
	s := clone(m.s)
	for i := range s.Groups {
		if s.Groups[i].ID == gid {
			s.Groups[i].OwnerID = u.ID
			s.Groups[i].OwnedSince = m.now()
			s.Groups[i].OwnerActivity = m.now()
			g = s.Groups[i]
		}
	}
	return g, m.commit(s)
}

// Cleanup queues normal drained deletion, never directly releases credentials.
func (m *Manager) Cleanup() error {
	m.policyMu.Lock()
	defer m.policyMu.Unlock()
	if err := m.sampleActivity(); err != nil {
		return err
	}
	m.mu.Lock()
	if m.closing {
		m.mu.Unlock()
		return nil
	}
	expired := []string{}
	for _, g := range m.s.Groups {
		if g.OwnerID != "" && !m.busy(g.ID) && !m.now().Before(g.LastActivity.Add(m.cleanupTimeout())) {
			expired = append(expired, g.ID)
		}
	}
	m.mu.Unlock()
	for _, id := range expired {
		if _, err := m.groupAction(id, "delete", "", "system"); err != nil {
			return err
		}
	}
	return nil
}
func (m *Manager) decorate(g *GroupStatus) {
	g.ClaimableAt = claimAt(g.Group)
	g.Claimable = !m.now().Before(g.ClaimableAt)
	g.CleanupAt = g.LastActivity.Add(m.cleanupTimeout())
	for _, d := range m.s.Devices {
		if d.GroupID == g.ID {
			g.AssignedDevices++
			if at := m.activity[d.ID]; !m.blocked[d.ID] && !at.IsZero() && m.now().Sub(at) < ActiveWindow {
				g.ActiveDevices++
			}
		}
	}
}

type DeviceStatus struct {
	storage.Device
	LastSeen time.Time `json:"last_seen,omitzero"`
	Active   bool      `json:"active"`
}

func (m *Manager) unassign(s *storage.Snapshot, gid string) {
	for i := range s.Devices {
		if s.Devices[i].GroupID == gid {
			s.Devices[i].GroupID = ""
		}
	}
}
func (m *Manager) detachDeletedDevices(before storage.Snapshot, gid string) {
	for _, d := range before.Devices {
		if d.GroupID == gid {
			m.dispatcher.Revoke(netip.MustParseAddr(d.Address))
		}
	}
}
