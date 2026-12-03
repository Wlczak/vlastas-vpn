package control

import (
	"github.com/Wlczak/vlastas-vpn/routing"
	"testing"
	"time"
)

type reportingPeers struct {
	peers
	values []routing.PeerStats
}

func (p *reportingPeers) PeerStats() ([]routing.PeerStats, error) { return p.values, nil }
func TestKeepaliveCountersRefreshActivityWithoutRoutedTraffic(t *testing.T) {
	m, _, admin, alice, _ := secured(t)
	now := time.Now()
	m.now = func() time.Time { return now }
	root, owner := m.For(admin.ID), m.For(alice.ID)
	if _, err := root.CreateCredential("key", key(1), "10.64.0.2", 0); err != nil {
		t.Fatal(err)
	}
	g, _, err := owner.CreateGroup("Brazil", "", "br")
	if err != nil {
		t.Fatal(err)
	}
	m.Tick()
	d, err := owner.AddDevice(key(3), g.ID, "", "Laptop")
	if err != nil {
		t.Fatal(err)
	}
	source := &reportingPeers{values: []routing.PeerStats{{PublicKey: d.PublicKey, LastHandshake: now, ReceiveBytes: 16}}}
	m.peers = source
	if err = m.SampleActivity(); err != nil {
		t.Fatal(err)
	}
	now = now.Add(14 * time.Minute)
	source.values[0].ReceiveBytes += 16
	if err = m.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if m.busy(g.ID) {
		t.Fatal("keepalive did not prevent cleanup")
	}
	stored, err := m.repo.Load()
	if err != nil || !stored.Groups[0].LastActivity.Equal(now) {
		t.Fatal("activity not persisted")
	}
	now = now.Add(3 * time.Minute)
	if err = m.SampleActivity(); err != nil {
		t.Fatal(err)
	}
	devices, err := owner.Devices()
	if err != nil || devices[0].Active {
		t.Fatal("unchanged counters kept device online")
	}
	now = now.Add(12 * time.Minute)
	if err = m.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if !m.busy(g.ID) {
		t.Fatal("inactive connection not cleaned up")
	}
}
