package control

import (
	"github.com/Wlczak/vlastas-vpn/routing"
	"time"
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
				if at.After(g.LastActivity) {
					g.LastActivity = at
				}
				if g.OwnerID == d.OwnerID && at.After(g.OwnerActivity) {
					g.OwnerActivity = at
				}
			}
		}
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
	before := clone(m.s)
	for _, d := range m.s.Devices {
		p, exists := byKey[d.PublicKey]
		if !exists || m.blocked[d.ID] {
			continue
		}
		last := m.previousHandshake[d.ID]
		if p.ReceiveBytes > m.previousRx[d.ID] || p.LastHandshake.After(last) {
			m.noteActivity(d.ID, m.now())
		}
		m.previousRx[d.ID] = p.ReceiveBytes
		m.previousHandshake[d.ID] = p.LastHandshake
	}
	if err = m.commit(clone(m.s)); err != nil {
		m.s = before
		return err
	}
	return nil
}
