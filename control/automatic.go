package control

import (
	"math/rand/v2"
	"net/netip"
	"strings"
	"time"

	"github.com/Wlczak/vlastas-vpn/state"
	"github.com/Wlczak/vlastas-vpn/storage"
)

func normalizePreference(p storage.LocationPreference) storage.LocationPreference {
	p.Country = strings.ToLower(strings.TrimSpace(p.Country))
	p.Hostname = strings.ToLower(strings.TrimSpace(p.Hostname))
	return p
}

func (m *Manager) validatePreference(p storage.LocationPreference) error {
	if p.Hostname != "" {
		if _, err := m.catalog.Resolve(p.Hostname); err != nil {
			return m.relayError()
		}
	}
	if p.Country != "" {
		catalog := m.catalog.View()
		for _, relay := range catalog.Locations {
			if strings.EqualFold(relay.CountryCode, p.Country) {
				return nil
			}
		}
		if catalog.FetchedAt.IsZero() {
			return bad(503, "relay catalog unavailable")
		}
		return bad(400, "country must have an active WireGuard relay")
	}
	return nil
}

func (m *Manager) autoConnectDevices() {
	waiting := map[string]bool{}
	for _, op := range m.s.Operations {
		if op.DeviceID != "" && pending(op) {
			waiting[op.DeviceID] = true
		}
	}
	var eligible []storage.Device
	for _, d := range m.s.Devices {
		if d.GroupID == "" && !d.AutoConnectPaused && !m.blocked[d.ID] && !m.revoking[d.ID] && !waiting[d.ID] {
			eligible = append(eligible, d)
		}
	}
	if len(eligible) == 0 || m.observePeerActivity() != nil {
		return
	}
	var relays map[string]state.MullvadServerLocation
	catalog := state.CatalogView{}
	now := m.now()
	for _, d := range eligible {
		if seen := m.activity[d.ID]; seen.IsZero() || now.Sub(seen) >= ActiveWindow {
			continue
		}
		if relays == nil {
			catalog = m.catalog.View()
			relays = make(map[string]state.MullvadServerLocation, len(catalog.Locations))
			for _, relay := range catalog.Locations {
				relays[relay.Hostname] = relay
			}
		}
		m.autoConnectDevice(d, catalog.Locations, relays, now)
	}
}

func (m *Manager) autoConnectDevice(d storage.Device, locations []state.MullvadServerLocation, relays map[string]state.MullvadServerLocation, now time.Time) {
	preference := d.LocationPreference
	anyLocation := preference.Country == "" && preference.Hostname == ""
	country, city := relayArea(preference.Hostname, relays)
	if country == "" {
		country = preference.Country
	}
	rank := func(host string) int {
		if host == preference.Hostname {
			return 3
		}
		relayCountry, relayCity := relayArea(host, relays)
		if country != "" && country == relayCountry {
			if city != "" && city == relayCity {
				return 2
			}
			return 1
		}
		return 0
	}

	var groups []string
	best, connected := -1, false
	for _, g := range m.s.Groups {
		r := m.running[g.ID]
		if !g.Enabled || r == nil {
			continue
		}
		host, ready := g.Location, r.phase == "connected"
		switch {
		case ready:
			host = r.applied
		case r.phase == "starting":
		default:
			continue
		}
		score := rank(host)
		if score > best || (score == best && ready && !connected) {
			groups = groups[:0]
			best, connected = score, ready
		}
		if score == best && ready == connected && (anyLocation || len(groups) == 0) {
			groups = append(groups, g.ID)
		}
	}
	credential := m.availableCredential()
	var newRelays []string
	if credential != "" {
		bestRelay := best
		for _, relay := range locations {
			if now.Before(m.relayRetry[relay.Hostname]) {
				continue
			}
			score := rank(relay.Hostname)
			if score > bestRelay {
				newRelays = newRelays[:0]
				bestRelay = score
			}
			if score > best && score == bestRelay && (anyLocation || len(newRelays) == 0) {
				newRelays = append(newRelays, relay.Hostname)
			}
		}
	}
	if len(groups) == 0 && len(newRelays) == 0 {
		return
	}
	s := clone(m.s)
	var target string
	if len(newRelays) > 0 {
		relay := newRelays[rand.IntN(len(newRelays))]
		target = m.stageAutomaticGroup(&s, credential, relay, d.OwnerID)
	} else {
		target = groups[rand.IntN(len(groups))]
	}
	_, _ = m.queueConnect(s, d, target, d.OwnerID, true)
}

func relayArea(host string, relays map[string]state.MullvadServerLocation) (string, string) {
	if relay, ok := relays[host]; ok && relay.CountryCode != "" {
		return strings.ToLower(relay.CountryCode), strings.ToLower(relay.CityCode)
	}
	// A saved preference or running group can outlive a catalog entry.
	parts := strings.SplitN(host, "-", 4)
	if len(parts) == 4 && len(parts[0]) == 2 && parts[2] == "wg" {
		return parts[0], parts[1]
	}
	return "", ""
}

func (m *Manager) delayRelayRetry(g storage.Group) {
	if g.Automatic {
		m.relayRetry[g.Location] = m.now().Add(30 * time.Second)
	}
}

func (m *Manager) setAssignment(s *storage.Snapshot, d storage.Device, target string) {
	for i := range s.Devices {
		if s.Devices[i].ID == d.ID {
			s.Devices[i].GroupID = target
			break
		}
	}
	seen := m.activity[d.ID]
	for i := range s.Groups {
		g := &s.Groups[i]
		if g.ID == target {
			updateGroupActivity(g, d.OwnerID, seen)
			break
		}
	}
}

func (m *Manager) applyAssignment(d storage.Device, target string) {
	ip := netip.MustParseAddr(d.Address)
	if m.blocked[d.ID] || m.revoking[d.ID] || (target == "" && d.AutoConnectPaused) {
		m.dispatcher.Revoke(ip)
		return
	}
	m.dispatcher.Assign(d.ID, target, ip, d.OwnerID)
}
