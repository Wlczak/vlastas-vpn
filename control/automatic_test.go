package control

import (
	"testing"
	"time"

	"github.com/Wlczak/vlastas-vpn/routing"
	"github.com/Wlczak/vlastas-vpn/state"
	"github.com/Wlczak/vlastas-vpn/storage"
)

type automaticCatalog struct{ connectCatalog }

func (automaticCatalog) View() state.CatalogView {
	view := (connectCatalog{}).View()
	view.Locations[0].CityCode = "sao"
	view.Locations = append(view.Locations, state.MullvadServerLocation{Hostname: "br-sao-wg-002", CountryCode: "br", CityCode: "sao"})
	return view
}

func (automaticCatalog) Resolve(host string) (state.MullvadServerLocation, error) {
	if host == "br-sao-wg-002" {
		relay, err := (catalog{}).Resolve("br")
		relay.Hostname = host
		return relay, err
	}
	return (catalog{}).Resolve(host)
}

func TestWireGuardActivityUsesClosestRunningGroupWhenKeysAreInUse(t *testing.T) {
	m, repo, _, _, now := fixture(t)
	m.catalog = automaticCatalog{}
	group(t, m, 1, "au")
	near := group(t, m, 2, "br")
	preference := storage.LocationPreference{Hostname: "br-sao-wg-002"}
	d, err := m.registerDevice(key(3), "", "", "owner", "Laptop", &preference)
	if err != nil {
		t.Fatal(err)
	}
	source := &reportingPeers{}
	m.peers = source
	m.Tick()
	if repo.s.Devices[0].GroupID != "" {
		t.Fatal("allocated a route before the device connected")
	}
	source.values = []routing.PeerStats{{PublicKey: d.PublicKey, LastHandshake: *now}}
	m.dispatcher.Forward(datagram(d.Address, 1000))
	m.Tick()
	if got := repo.s.Devices[0]; got.GroupID != near.ID || got.LocationPreference != preference {
		t.Fatalf("assignment should favor the same city and preserve the preference: %+v", got)
	}
	if g := m.running[near.ID].gateway.(*gateway); g.packets != 1 {
		t.Fatalf("initial packet was not forwarded: %d packets", g.packets)
	}
	if _, err := m.addDevice(key(4), near.ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := m.queueDeviceMove(d.ID, "", "disconnect", "owner"); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(5 * time.Second)
	source.values[0].ReceiveBytes++
	m.Tick()
	if got := repo.s.Devices[0]; got.GroupID != "" || !got.AutoConnectPaused {
		t.Fatalf("explicit disconnect should pause automatic assignment: %+v", got)
	}
	if _, err := m.moveDevice(d.ID, "", "owner"); err != nil {
		t.Fatal(err)
	}
	m.Tick()
	if got := repo.s.Devices[0]; got.GroupID != near.ID || got.AutoConnectPaused {
		t.Fatalf("automatic assignment should resume: %+v", got)
	}
}

func TestWireGuardActivityStartsPreferredRelayWithFreeKey(t *testing.T) {
	m, repo, _, _, now := fixture(t)
	m.catalog = automaticCatalog{}
	group(t, m, 1, "au")
	if _, err := m.createCredential("spare", key(2), "10.64.0.2", 0); err != nil {
		t.Fatal(err)
	}
	preference := storage.LocationPreference{Hostname: "br-sao-wg-002"}
	d, err := m.registerDevice(key(3), "", "", "owner", "", &preference)
	if err != nil {
		t.Fatal(err)
	}
	m.peers = &reportingPeers{values: []routing.PeerStats{{PublicKey: d.PublicKey, LastHandshake: *now}}}
	m.Tick()
	m.Tick()
	g, err := m.group(repo.s.Devices[0].GroupID)
	if err != nil || g.Location != preference.Hostname || !g.Automatic {
		t.Fatalf("preferred relay was not started: %+v %v", g, err)
	}
}

func TestWireGuardActivityWithoutPreferenceVariesNewRelay(t *testing.T) {
	first := ""
	for range 64 {
		m, repo, _, _, now := fixture(t)
		m.catalog = connectCatalog{}
		if _, err := m.createCredential("spare", key(1), "10.64.0.2", 0); err != nil {
			t.Fatal(err)
		}
		d, err := m.addDevice(key(2), "", "")
		if err != nil {
			t.Fatal(err)
		}
		m.peers = &reportingPeers{values: []routing.PeerStats{{PublicKey: d.PublicKey, LastHandshake: *now}}}
		m.Tick()
		if len(repo.s.Groups) != 1 {
			t.Fatalf("expected one new group, got %d", len(repo.s.Groups))
		}
		location := repo.s.Groups[0].Location
		if first == "" {
			first = location
		} else if location != first {
			return
		}
	}
	t.Fatalf("selected %q for all 64 new groups", first)
}
