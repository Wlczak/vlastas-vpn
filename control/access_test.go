package control

import (
	"github.com/Wlczak/vlastas-vpn/auth"
	"github.com/Wlczak/vlastas-vpn/routing"
	"github.com/Wlczak/vlastas-vpn/storage"
	"github.com/Wlczak/vlastas-vpn/vpn"
	"net/netip"
	"testing"
)

func secured(t *testing.T) (*Manager, *auth.Service, auth.Account, auth.Account, auth.Account) {
	t.Helper()
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	accounts := auth.New(db.Database())
	inv, err := accounts.Bootstrap()
	if err != nil {
		t.Fatal(err)
	}
	admin, err := accounts.Redeem(inv.Token, "admin", "a long password")
	if err != nil {
		t.Fatal(err)
	}
	add := func(name string) auth.Account {
		t.Helper()
		i, e := accounts.Invite(admin.ID, "")
		if e != nil {
			t.Fatal(e)
		}
		u, e := accounts.Redeem(i.Token, name, "a long password")
		if e != nil {
			t.Fatal(e)
		}
		return u
	}
	alice, bob := add("alice"), add("bob")
	d := routing.New()
	t.Cleanup(func() { _ = d.Close() })
	events := []string{}
	m, err := New(db, catalog{}, d, peers{}, func(c vpn.VpnConfig, _ func([]byte)) (vpn.PacketGateway, error) {
		return &gateway{events: &events, name: c.UpEndpoint}, nil
	}, accounts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m, accounts, admin, alice, bob
}
func TestAccessUsesLiveRolesAndOwnDevices(t *testing.T) {
	m, accounts, admin, alice, bob := secured(t)
	root := m.For(admin.ID)
	user := m.For(alice.ID)
	other := m.For(bob.ID)
	c, err := root.CreateCredential("key", key(1), "10.64.0.2", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = user.Credentials(); err == nil {
		t.Fatal("credential metadata leaked")
	}
	if _, _, err = user.CreateGroup("bad", c.ID, "br"); err == nil {
		t.Fatal("user selected credential")
	}
	g, _, err := user.CreateGroup("Brazil", "", "br")
	if err != nil || g.OwnerID != alice.ID {
		t.Fatal(err)
	}
	m.Tick()
	device, err := user.AddDevice(key(3), g.ID, "", "Laptop")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = other.GroupAction(g.ID, "location", "au", false); err == nil {
		t.Fatal("non-owner changed connection")
	}
	if err = other.RevokeDevice(device.ID); err == nil {
		t.Fatal("non-owner revoked device")
	}
	visible, err := other.Devices()
	if err != nil || len(visible) != 0 {
		t.Fatal("foreign devices leaked")
	}
	groups, err := other.Groups()
	if err != nil || len(groups) != 1 || groups[0].CredentialID != "" || groups[0].Stats != nil {
		t.Fatal("connection metadata leaked")
	}
	disabled := false
	if _, err = accounts.UpdateAccount(admin.ID, alice.ID, "", &disabled); err != nil {
		t.Fatal(err)
	}
	if _, err = user.Devices(); err == nil {
		t.Fatal("disabled account still authorized")
	}
	if err = m.SyncAccounts(); err != nil {
		t.Fatal(err)
	}
	if !m.blocked[device.ID] {
		t.Fatal("disabled device not blocked")
	}
}

func TestLegacyAdoptionKeepsLiveFlowsAndUpdatesAttribution(t *testing.T) {
	m, _, admin, _, _ := secured(t)
	c, err := m.createCredential("legacy", key(1), "10.64.0.2", 0)
	if err != nil {
		t.Fatal(err)
	}
	g, _, err := m.createGroup("legacy", c.ID, "br")
	if err != nil {
		t.Fatal(err)
	}
	m.Tick()
	d, err := m.addDevice(key(3), g.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	packet := datagram(d.Address, 1234)
	m.dispatcher.Forward(packet)
	_ = m.dispatcher.TakeUsage()
	before := m.running[g.ID].gateway
	if err = m.AdoptLegacy(admin.ID); err != nil {
		t.Fatal(err)
	}
	if m.running[g.ID].gateway != before || m.dispatcher.Remaining(g.ID, netip.MustParseAddr(d.Address)) != 1 {
		t.Fatal("adoption interrupted live routing")
	}
	m.dispatcher.Forward(packet)
	samples := m.dispatcher.TakeUsage()
	if len(samples) != 1 || samples[0].UserID != admin.ID {
		t.Fatal("legacy traffic not attributed to adopted owner")
	}
	s := m.snapshot()
	if s.Devices[0].OwnerID != admin.ID || s.Devices[0].PublicKey != d.PublicKey || s.Devices[0].Address != d.Address {
		t.Fatal("adoption changed device configuration")
	}
}
