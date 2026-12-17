package metrics

import (
	"github.com/Wlczak/vlastas-vpn/routing"
	"github.com/Wlczak/vlastas-vpn/storage"
	"testing"
	"time"
)

func TestHistoryAttributionRetentionAndRetry(t *testing.T) {
	s, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	r := New(s.Database())
	now := time.Now().Truncate(5 * time.Minute)
	r.Observe([]routing.Usage{{Bucket: now.Unix(), DeviceID: "d", UserID: "u", GroupID: "old", Upload: 100}, {Bucket: now.Unix(), DeviceID: "d", UserID: "u", GroupID: "new", Download: 200}, {Bucket: now.Add(-31 * 24 * time.Hour).Unix(), DeviceID: "d", UserID: "u", GroupID: "old", Upload: 999}}, now)
	if err = r.Flush(now); err != nil {
		t.Fatal(err)
	}
	if err = r.Flush(now); err != nil {
		t.Fatal(err)
	}
	v, err := r.History(now, "u", "")
	if err != nil || len(v) != 2 {
		t.Fatalf("history %+v %v", v, err)
	}
	var up, down uint64
	for _, p := range v {
		up += p.Upload
		down += p.Download
	}
	if up != 100 || down != 200 {
		t.Fatal("wrong attribution or double count")
	}
	v, err = r.History(now, "", "old")
	if err != nil || len(v) != 1 || v[0].Upload != 100 {
		t.Fatal("group filter")
	}
}

func TestFailedFlushKeepsFrozenBatchAndNewSamples(t *testing.T) {
	s, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	r := New(s.Database())
	now := time.Now()
	sample := func(n uint64) routing.Usage {
		return routing.Usage{Bucket: now.Unix(), DeviceID: "d", UserID: "u", GroupID: "g", Upload: n}
	}
	r.Observe([]routing.Usage{sample(10)}, now)
	session := routing.Session{ID: "session", DeviceID: "d", UserID: "u", GroupID: "g", StartedAt: now, LastActivity: now, FlowLimitDrops: 1, Revision: 1}
	r.ObserveSessions([]routing.Session{session})
	if _, err = s.Database().Exec("CREATE TRIGGER reject_usage BEFORE INSERT ON usage_buckets BEGIN SELECT RAISE(FAIL,'unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if r.Flush(now) == nil {
		t.Fatal("write failure ignored")
	}
	r.Observe([]routing.Usage{sample(20)}, now.Add(time.Second))
	session.FlowLimitDrops = 3
	session.Revision++
	r.ObserveSessions([]routing.Session{session})
	if _, err = s.Database().Exec("DROP TRIGGER reject_usage"); err != nil {
		t.Fatal(err)
	}
	if err = r.Flush(now); err != nil {
		t.Fatal(err)
	}
	if err = r.Flush(now); err != nil {
		t.Fatal(err)
	}
	v, err := r.History(now, "", "")
	if err != nil || len(v) != 1 || v[0].Upload != 30 {
		t.Fatal("retry lost or duplicated samples")
	}
	reopened := New(s.Database())
	sessions, err := reopened.OpenSessions()
	if err != nil || len(sessions) != 1 || sessions[0].FlowLimitDrops != 3 {
		t.Fatalf("retry lost or duplicated persisted session drops: %+v, %v", sessions, err)
	}
}
