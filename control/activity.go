package control

import (
	"time"

	"github.com/Wlczak/vlastas-vpn/routing"
	"github.com/Wlczak/vlastas-vpn/storage"
)

func (m *Manager) noteActivity(device string, at time.Time) {
	m.activity[device] = at
	for _, d := range m.s.Devices {
		if d.ID != device || d.GroupID == "" {
			continue
		}
		for i := range m.s.Groups {
			g := &m.s.Groups[i]
			if g.ID == d.GroupID {
				updateGroupActivity(g, d.OwnerID, at)
			}
		}
	}
}
func updateGroupActivity(g *storage.Group, owner string, at time.Time) {
	if at.After(g.LastActivity) {
		g.LastActivity = at
	}
	if g.OwnerID == owner && at.After(g.OwnerActivity) {
		g.OwnerActivity = at
	}
}
func (m *Manager) SampleActivity() error {
	m.policyMu.Lock()
	defer m.policyMu.Unlock()
	return m.sampleActivity()
}
func (m *Manager) sampleActivity() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.observePeerActivity(); err != nil {
		return err
	}
	return m.commit(clone(m.s))
}

// observePeerActivity is also used by the fast assignment loop without
// persisting each sample. Regular maintenance saves the activity timestamps.
func (m *Manager) observePeerActivity() error {
	source, ok := m.peers.(interface {
		PeerStats() ([]routing.PeerStats, error)
	})
	if !ok {
		return nil
	}
	stats, err := source.PeerStats()
	if err != nil {
		return bad(503, "client activity unavailable")
	}
	byKey := map[string]routing.PeerStats{}
	for _, p := range stats {
		byKey[p.PublicKey] = p
	}
	for _, d := range m.s.Devices {
		p, exists := byKey[d.PublicKey]
		if !exists || m.blocked[d.ID] || m.revoking[d.ID] {
			continue
		}
		last := m.previousHandshake[d.ID]
		if p.ReceiveBytes > m.previousRx[d.ID] || p.LastHandshake.After(last) {
			m.noteActivity(d.ID, m.now())
		}
		m.previousRx[d.ID] = p.ReceiveBytes
		m.previousHandshake[d.ID] = p.LastHandshake
	}
	return nil
}
