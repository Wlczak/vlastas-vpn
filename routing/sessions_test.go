package routing

import (
	"net/netip"
	"testing"
	"time"
)

func TestSessionActivityRestartAndCutover(t *testing.T) {
	now := time.Now()
	ip := netip.MustParseAddr("10.1.0.2")
	newDispatcher := func() *Dispatcher {
		d := NewWithClock(func() time.Time { return now })
		t.Cleanup(func() { _ = d.Close() })
		return d
	}
	d := newDispatcher()
	d.Assign("device", "group", ip)
	d.Attach("group", 1, &fakeGateway{}, "relay-a")
	initial := d.TakeSessions()
	if len(initial) != 1 || initial[0].EndedAt != nil {
		t.Fatalf("expected open session on assignment, got %+v", initial)
	}

	now = now.Add(14 * time.Minute)
	d.PeerActivity(ip, "device", now)
	active := d.TakeSessions()
	if len(active) != 1 || active[0].ID != initial[0].ID || !active[0].LastActivity.Equal(now) {
		t.Fatalf("expected peer activity to extend session, got %+v", active)
	}

	restarted := newDispatcher()
	restarted.RestoreSessions(active)
	restarted.Assign("device", "group", ip)
	restarted.RestoreAssignments()
	restarted.Attach("group", 2, &fakeGateway{}, "relay-a")
	now = now.Add(time.Minute)
	restarted.PeerActivity(ip, "device", now)
	if resumed := restarted.TakeSessions(); len(resumed) != 1 || resumed[0].ID != initial[0].ID {
		t.Fatalf("expected session to resume after restart, got %+v", resumed)
	}

	now = now.Add(SessionIdle)
	offline := restarted.TakeSessions()
	if len(offline) != 1 || offline[0].EndedAt == nil || !offline[0].EndedAt.Equal(now) || offline[0].EndReason != "offline" {
		t.Fatalf("expected session to expire at idle deadline, got %+v", offline)
	}

	restarted.PeerActivity(ip, "device", now)
	returned := restarted.TakeSessions()
	if len(returned) != 1 || returned[0].ID == initial[0].ID || returned[0].EndedAt != nil {
		t.Fatalf("expected new session on return, got %+v", returned)
	}
	restarted.Detach("group", "destination_changed")
	if ended := restarted.TakeSessions(); len(ended) != 1 || ended[0].ID != returned[0].ID || ended[0].EndReason != "destination_changed" {
		t.Fatalf("expected old relay session to end at cutover, got %+v", ended)
	}
	restarted.Attach("group", 3, &fakeGateway{}, "relay-b")
	if next := restarted.TakeSessions(); len(next) != 1 || next[0].Relay != "relay-b" || next[0].ID == returned[0].ID {
		t.Fatalf("expected new relay session, got %+v", next)
	}
	restarted.Revoke(ip)
	if ended := restarted.TakeSessions(); len(ended) != 1 || ended[0].EndReason != "disconnected" {
		t.Fatalf("expected explicit disconnect to end session, got %+v", ended)
	}
}
