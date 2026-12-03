package control

import "testing"

func TestSettingsAndUsageAreAdminOnly(t *testing.T) {
	m, _, admin, alice, _ := secured(t)
	root, user := m.For(admin.ID), m.For(alice.ID)
	if _, err := user.Settings(); err == nil {
		t.Fatal("user read deployment settings")
	}
	if _, err := user.Statistics("", ""); err == nil {
		t.Fatal("user read usage")
	}
	bad, endpoint := "1s", "vpn.example:51821"
	if _, err := root.UpdateSettings(&bad, &endpoint); err == nil {
		t.Fatal("invalid timeout accepted")
	}
	duration := "20m"
	v, err := root.UpdateSettings(&duration, &endpoint)
	if err != nil || v.PublicEndpoint != endpoint || v.RetentionDays != 365 {
		t.Fatal(err)
	}
	if _, err = root.CreateCredential("key", key(1), "10.64.0.2", 0); err != nil {
		t.Fatal(err)
	}
	g, _, err := user.CreateGroup("Brazil", "", "br")
	if err != nil {
		t.Fatal(err)
	}
	m.Tick()
	d, err := user.AddDevice(key(3), g.ID, "", "Laptop")
	if err != nil {
		t.Fatal(err)
	}
	m.dispatcher.Forward(datagram(d.Address, 1234))
	if err = m.FlushUsage(); err != nil {
		t.Fatal(err)
	}
	stats, err := root.Statistics(alice.ID, g.ID)
	if err != nil || len(stats.History) != 1 || stats.History[0].UserID != alice.ID || stats.History[0].Upload != 28 {
		t.Fatalf("attribution: %+v %v", stats, err)
	}
}
