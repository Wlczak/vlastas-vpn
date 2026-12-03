package control

import (
	"github.com/Wlczak/vlastas-vpn/auth"
	"github.com/Wlczak/vlastas-vpn/routing"
	"github.com/Wlczak/vlastas-vpn/storage"
	"github.com/Wlczak/vlastas-vpn/vpn"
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
