package metrics

import (
	"github.com/Wlczak/vlastas-vpn/routing"
	"github.com/Wlczak/vlastas-vpn/storage"
	"testing"
	"time"
)

func TestArchivedDeviceIdentityAndWeeklyRetention(t *testing.T) {
	store, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	snap := storage.Snapshot{Devices: []storage.Device{{ID: "original", Name: "Old laptop", OwnerID: "alice", Address: "10.1.0.2", PublicKey: "key"}}}
	if err = store.Save(snap); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(5 * time.Minute)
	r := New(store.Database())
	r.Observe([]routing.Usage{{Bucket: now.Unix(), DeviceID: "original", UserID: "alice", Upload: 99}, {Bucket: now.Add(-100 * 24 * time.Hour).Unix(), DeviceID: "original", UserID: "alice", Upload: 22}, {Bucket: now.Add(-366 * 24 * time.Hour).Unix(), DeviceID: "original", UserID: "alice", Upload: 700}}, now)
	if err = r.Flush(now); err != nil {
		t.Fatal(err)
	}
	// Reuse the name, address and key with a different identity; attribution stays separate.
	snap.Devices[0].ID = "replacement"
	if err = store.Save(snap); err != nil {
		t.Fatal(err)
	}
	got, err := r.HistoryFor(now, "", "", "original", 365)
	if err != nil || len(got) != 2 || !got[0].Removed || got[0].DeviceName != "Old laptop" {
		t.Fatalf("archive %+v %v", got, err)
	}
	summary, e := r.SummaryFor(now, "alice", "", "original", 365)
	if e != nil || len(summary) != 1 || summary[0].Upload != 121 || !summary[0].Removed {
		t.Fatalf("aggregated report %+v %v", summary, e)
	}
	var n int
	if err = store.Database().QueryRow("SELECT count(*) FROM usage_buckets").Scan(&n); err != nil || n != 3 {
		t.Fatal("flush deleted old rows", err)
	}
	if err = r.Prune(now); err != nil {
		t.Fatal(err)
	}
	if err = store.Database().QueryRow("SELECT count(*) FROM usage_buckets").Scan(&n); err != nil || n != 2 {
		t.Fatal("expired bucket not removed", err)
	}
	r = New(store.Database())
	if due, e := r.CleanupDue(now.Add(6 * 24 * time.Hour)); e != nil || due {
		t.Fatal("weekly schedule lost", e)
	}
	if due, e := r.CleanupDue(now.Add(7 * 24 * time.Hour)); e != nil || !due {
		t.Fatal("overdue cleanup missed", e)
	}
	if err = r.Prune(now.Add(367 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err = store.Database().QueryRow("SELECT count(*) FROM resource_history WHERE id='original'").Scan(&n); err != nil || n != 0 {
		t.Fatal("old archive retained", err)
	}
	if err = store.Database().QueryRow("SELECT count(*) FROM resource_history WHERE id='replacement'").Scan(&n); err != nil || n != 1 {
		t.Fatal("active record purged", err)
	}
}
