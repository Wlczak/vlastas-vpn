package control

import (
	"github.com/Wlczak/vlastas-vpn/storage"
	"testing"
	"time"
)

func TestClaimsTransferOwnershipAndEnforceTenure(t *testing.T) {
	m, _, admin, alice, bob := secured(t)
	now := time.Now()
	m.now = func() time.Time { return now }
	root, owner, member := m.For(admin.ID), m.For(alice.ID), m.For(bob.ID)
	if _, err := root.CreateCredential("key", key(1), "10.64.0.2", 0); err != nil {
		t.Fatal(err)
	}
	g, _, err := owner.CreateGroup("Brazil", "", "br")
	if err != nil {
		t.Fatal(err)
	}
	m.Tick()
	first, err := owner.AddDevice(key(3), g.ID, "", "Alice")
	if err != nil {
		t.Fatal(err)
	}
	second, err := member.AddDevice(key(4), g.ID, "", "Bob")
	if err != nil {
		t.Fatal(err)
	}
	m.noteActivity(first.ID, now)
	m.noteActivity(second.ID, now)
	if _, err = member.Claim(g.ID, false); err == nil {
		t.Fatal("claimed active owner")
	}
	if _, err = owner.GroupAction(g.ID, "location", "au", false); err == nil {
		t.Fatal("foreign activity ignored")
	}
	original := m.running[g.ID].gateway
	now = now.Add(3 * time.Minute)
	m.noteActivity(second.ID, now)
	claimed, err := member.Claim(g.ID, false)
	if err != nil || claimed.OwnerID != bob.ID {
		t.Fatal(err)
	}
	if m.running[g.ID].gateway != original {
		t.Fatal("claim restarted gateway")
	}
	if _, err = owner.GroupAction(g.ID, "delete", "", false); err == nil {
		t.Fatal("previous owner retained privileges")
	}
	if _, err = member.Claim(g.ID, false); err == nil {
		t.Fatal("self renewal accepted")
	}
	now = now.Add(24 * time.Hour)
	m.noteActivity(second.ID, now)
	if _, err = owner.Claim(g.ID, false); err != nil {
		t.Fatal("24-hour tenure not claimable", err)
	}
	if _, err = owner.GroupAction(g.ID, "delete", "", false); err == nil {
		t.Fatal("claim bypassed other user's active device")
	}
	if _, err = root.GroupAction(g.ID, "delete", "", true); err != nil {
		t.Fatal(err)
	}
	m.Tick()
	m.Tick()
	if len(m.snapshot().Groups) != 0 {
		t.Fatal("forced deletion not complete")
	}
	for _, d := range m.snapshot().Devices {
		if d.GroupID != "" {
			t.Fatal("device not detached")
		}
	}
	pool, err := root.Pool()
	if err != nil || pool["available"] != 1 {
		t.Fatal("key not released after stop")
	}
}
func TestOwnDevicesDoNotBlockAndCleanupPreservesDevices(t *testing.T) {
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
	m.noteActivity(d.ID, now)
	if _, err = owner.GroupAction(g.ID, "location", "au", false); err != nil {
		t.Fatal("own device blocked location change", err)
	}
	m.Tick()
	m.Tick()
	m.Tick()
	now = now.Add(14 * time.Minute)
	if err = m.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if m.busy(g.ID) {
		t.Fatal("cleanup ran early")
	}
	now = now.Add(time.Minute)
	if err = m.Cleanup(); err != nil {
		t.Fatal(err)
	}
	before, _ := root.Pool()
	if before["available"] != 0 {
		t.Fatal("key released before shutdown")
	}
	m.Tick()
	m.Tick()
	devices, err := owner.Devices()
	if err != nil || len(devices) != 1 || devices[0].GroupID != "" {
		t.Fatal("cleanup lost device or assignment remains")
	}
	after, _ := root.Pool()
	if after["available"] != 1 {
		t.Fatal("credential not released")
	}
}

func TestConcurrentCredentialAllocationAndClaims(t *testing.T) {
	m, _, admin, alice, bob := secured(t)
	now := time.Now()
	m.now = func() time.Time { return now }
	root := m.For(admin.ID)
	if _, err := root.CreateCredential("key", key(1), "10.64.0.2", 0); err != nil {
		t.Fatal(err)
	}
	type result struct {
		g   storage.Group
		err error
	}
	out := make(chan result, 2)
	for _, u := range []string{alice.ID, bob.ID} {
		go func(user string) { g, _, err := m.For(user).CreateGroup("shared", "", "br"); out <- result{g, err} }(u)
	}
	one, two := <-out, <-out
	if (one.err == nil) == (two.err == nil) {
		t.Fatal("credential reserved more than once")
	}
	g := one.g
	if one.err != nil {
		g = two.g
	}
	m.Tick()
	for i, u := range []string{admin.ID, alice.ID, bob.ID} {
		if _, err := m.For(u).AddDevice(key(byte(i+3)), g.ID, "", "member"); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(4 * time.Minute)
	candidates := []string{admin.ID, alice.ID, bob.ID}
	claims := make(chan error, 2)
	for _, u := range candidates {
		if u == g.OwnerID {
			continue
		}
		go func(user string) { _, err := m.For(user).Claim(g.ID, false); claims <- err }(u)
	}
	a, b := <-claims, <-claims
	if (a == nil) == (b == nil) {
		t.Fatal("multiple simultaneous owners won claim")
	}
}
