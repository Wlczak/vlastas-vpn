package control

import (
	"testing"
	"time"

	"github.com/Wlczak/vlastas-vpn/state"
)

type connectCatalog struct{ catalog }

func (connectCatalog) View() state.CatalogView {
	return state.CatalogView{FetchedAt: time.Now(), Locations: []state.MullvadServerLocation{
		{Hostname: "br", CountryCode: "br"},
		{Hostname: "au", CountryCode: "au"},
	}}
}

func TestConnectSharesPendingStartupAndProtectsSharedRoute(t *testing.T) {
	m, repo, _, _, now := fixture(t)
	m.catalog = connectCatalog{}
	if _, err := m.createCredential("upstream", key(1), "10.64.0.1", 0); err != nil {
		t.Fatal(err)
	}
	first, err := m.addDevice(key(2), "", "", "first")
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.addDevice(key(3), "", "", "second")
	if err != nil {
		t.Fatal(err)
	}
	connect, err := m.connectDevice(first.ID, "br", "", "first")
	if err != nil {
		t.Fatal(err)
	}
	retry, err := m.connectDevice(first.ID, "br", "", "first")
	if err != nil || retry.ID != connect.ID {
		t.Fatalf("retry should return the original operation: %+v %v", retry, err)
	}
	other, err := m.connectDevice(second.ID, "br", "", "second")
	if err != nil || other.Target != connect.Target {
		t.Fatalf("second device should reuse the pending start: %+v %v", other, err)
	}
	m.Tick()
	m.Tick()
	if len(repo.s.Groups) != 1 || repo.s.Devices[0].GroupID != connect.Target || repo.s.Devices[1].GroupID != connect.Target {
		t.Fatalf("expected both devices to share the new group: %+v", repo.s.Devices)
	}
	if _, err := m.connectDevice(first.ID, "au", "", "first"); err == nil {
		t.Fatal("location change rewrote a connection shared with another phone")
	}
	disconnect, err := m.queueDeviceMove(second.ID, "", "disconnect", "second")
	if err != nil || disconnect.Deadline.Sub(*now) != 5*time.Second {
		t.Fatalf("expected a five-second disconnect deadline: %+v %v", disconnect, err)
	}
	m.Tick()
	switchLocation, err := m.connectDevice(first.ID, "au", "", "first")
	if err != nil || switchLocation.GroupID != connect.Target || switchLocation.Kind != "location" {
		t.Fatalf("the sole remaining owner should be able to change location: %+v %v", switchLocation, err)
	}
	m.Tick()
	m.Tick()
	m.Tick()
	if m.groups()[0].AppliedLocation != "au" {
		t.Fatal("exclusive group did not switch to Australia")
	}
}
