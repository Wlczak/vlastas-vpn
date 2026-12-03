package control

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"github.com/Wlczak/vlastas-vpn/routing"
	"github.com/Wlczak/vlastas-vpn/state"
	"github.com/Wlczak/vlastas-vpn/storage"
	"github.com/Wlczak/vlastas-vpn/vpn"
	"net/netip"
	"testing"
	"time"
)

type memoryRepo struct {
	s    storage.Snapshot
	fail bool
}

func (r *memoryRepo) Load() (storage.Snapshot, error) { return clone(r.s), nil }
func (r *memoryRepo) Save(s storage.Snapshot) error {
	if r.fail {
		return fmt.Errorf("disk full")
	}
	r.s = clone(s)
	return nil
}

type catalog struct{}

func (catalog) Resolve(h string) (state.MullvadServerLocation, error) {
	if h != "br" && h != "au" {
		return state.MullvadServerLocation{}, fmt.Errorf("missing")
	}
	ip := "192.0.2.1"
	if h == "au" {
		ip = "192.0.2.2"
	}
	return state.MullvadServerLocation{Hostname: h, IPv4AddrIn: ip, Pubkey: key(9)}, nil
}
func (catalog) View() state.CatalogView { return state.CatalogView{FetchedAt: time.Now()} }

type peers struct{}

func (peers) AddPeer(string, string) error { return nil }
func (peers) RemovePeer(string) error      { return nil }

type gateway struct {
	closed  bool
	events  *[]string
	name    string
	packets int
}

func (g *gateway) Send([]byte) error { g.packets++; return nil }
func (g *gateway) Close()            { g.closed = true; *g.events = append(*g.events, "stop "+g.name) }
func key(v byte) string {
	b := make([]byte, 32)
	b[0] = v
	b[10] = v
	return base64.StdEncoding.EncodeToString(b)
}
func fixture(t *testing.T) (*Manager, *memoryRepo, *[]string, *bool, *time.Time) {
	t.Helper()
	now := time.Now()
	events := []string{}
	fail := false
	r := &memoryRepo{}
	d := routing.NewWithClock(func() time.Time { return now })
	t.Cleanup(func() { _ = d.Close() })
	m, err := New(r, catalog{}, d, peers{}, func(c vpn.VpnConfig, _ func([]byte)) (vpn.PacketGateway, error) {
		events = append(events, "start "+c.UpEndpoint)
		if fail {
			return nil, fmt.Errorf("startup")
		}
		return &gateway{name: c.UpEndpoint, events: &events}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	m.now = func() time.Time { return now }
	t.Cleanup(m.Close)
	return m, r, &events, &fail, &now
}
func group(t *testing.T, m *Manager, n byte, host string) storage.Group {
	t.Helper()
	c, err := m.CreateCredential("key", key(n), fmt.Sprintf("10.64.0.%d", n), 0)
	if err != nil {
		t.Fatal(err)
	}
	g, _, err := m.CreateGroup(host, c.ID, host)
	if err != nil {
		t.Fatal(err)
	}
	m.Tick()
	return g
}
func TestSwitchStopsOldBeforeNewAndFailsClosed(t *testing.T) {
	m, _, events, fail, _ := fixture(t)
	g := group(t, m, 1, "br")
	o, err := m.GroupAction(g.ID, "location", "au")
	if err != nil || o.Phase != "draining" {
		t.Fatal(err)
	}
	if _, err = m.GroupAction(g.ID, "stop", ""); err == nil {
		t.Fatal("overlapping operation accepted")
	}
	m.Tick()
	m.Tick()
	if len(*events) != 2 || (*events)[1] != "stop 192.0.2.1:51820" {
		t.Fatalf("stop ordering: %v", *events)
	}
	*fail = true
	m.Tick()
	status := m.Groups()[0]
	if status.Phase != "failed" || status.AppliedLocation != "" {
		t.Fatalf("failed group still applied: %+v", status)
	}
	if m.running[g.ID].gateway != nil {
		t.Fatal("gateway still active")
	}
	*fail = false
	if _, err = m.GroupAction(g.ID, "start", ""); err != nil {
		t.Fatal(err)
	}
	m.Tick()
	if m.Groups()[0].AppliedLocation != "au" {
		t.Fatal("retry failed")
	}
}
func TestMoveDrainsAndPersistsAssignment(t *testing.T) {
	m, r, _, _, now := fixture(t)
	br := group(t, m, 1, "br")
	au := group(t, m, 2, "au")
	dev, err := m.AddDevice(key(3), br.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	o, err := m.MoveDevice(dev.ID, au.ID)
	if err != nil {
		t.Fatal(err)
	}
	if m.Snapshot().Devices[0].GroupID != br.ID {
		t.Fatal("moved before drain")
	}
	*now = now.Add(30 * time.Second)
	m.Tick()
	if r.s.Devices[0].GroupID != au.ID {
		t.Fatal("move not persisted")
	}
	for _, v := range m.Snapshot().Operations {
		if v.ID == o.ID && v.Phase != "completed" {
			t.Fatal("not completed")
		}
	}
}
func TestFailedPersistenceDoesNotChangeDesiredState(t *testing.T) {
	m, r, _, _, _ := fixture(t)
	g := group(t, m, 1, "br")
	r.fail = true
	if _, err := m.GroupAction(g.ID, "location", "au"); err == nil {
		t.Fatal("write failure ignored")
	}
	if m.Groups()[0].Location != "br" {
		t.Fatal("failed save changed memory")
	}
	if _, err := m.AddDevice(key(3), g.ID, netip.MustParseAddr("10.1.0.2").String()); err == nil {
		t.Fatal("device save failure ignored")
	}
	r.fail = false
}
func TestRestoreUsesRequestedLocationAndInterruptsOldOperation(t *testing.T) {
	m, r, _, _, _ := fixture(t)
	g := group(t, m, 1, "br")
	op, err := m.GroupAction(g.ID, "location", "au")
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	d := routing.New()
	defer func() { _ = d.Close() }()
	events := []string{}
	restored, err := New(r, catalog{}, d, peers{}, func(c vpn.VpnConfig, _ func([]byte)) (vpn.PacketGateway, error) {
		return &gateway{name: c.UpEndpoint, events: &events}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	restored.Tick()
	if restored.Groups()[0].AppliedLocation != "au" {
		t.Fatal("desired target not restored")
	}
	for _, o := range restored.Snapshot().Operations {
		if o.ID == op.ID && o.Phase != "failed" {
			t.Fatal("interrupted op not failed")
		}
	}
}

func datagram(src string, port uint16) []byte {
	b := make([]byte, 28)
	b[0] = 0x45
	b[2], b[3] = 0, 28
	b[8] = 64
	b[9] = 17
	ip := netip.MustParseAddr(src).As4()
	copy(b[12:16], ip[:])
	copy(b[16:20], []byte{8, 8, 8, 8})
	binary.BigEndian.PutUint16(b[20:22], port)
	binary.BigEndian.PutUint16(b[22:24], 53)
	binary.BigEndian.PutUint16(b[24:26], 8)
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(b[10:12], ^uint16(sum))
	return b
}
func TestHardDrainDeadlineAndUnrelatedGroup(t *testing.T) {
	m, _, events, _, now := fixture(t)
	br := group(t, m, 1, "br")
	au := group(t, m, 2, "au")
	dev, err := m.AddDevice(key(3), br.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	other, err := m.AddDevice(key(4), au.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	p := datagram(dev.Address, 1000)
	m.dispatcher.Forward(p)
	old := m.running[br.ID].gateway.(*gateway)
	if old.packets != 1 {
		t.Fatal("flow not forwarded")
	}
	op, err := m.GroupAction(br.ID, "location", "au")
	if err != nil {
		t.Fatal(err)
	}
	m.dispatcher.Forward(datagram(dev.Address, 1001))
	if old.packets != 1 {
		t.Fatal("new flow admitted while draining")
	}
	for j := 0; j < 3; j++ {
		*now = now.Add(9 * time.Second)
		m.dispatcher.Forward(p)
	}
	*now = now.Add(2 * time.Second)
	m.Tick()
	if m.Groups()[0].Phase == "stopping" {
		t.Fatal("drain stopped before deadline")
	}
	m.dispatcher.Forward(datagram(other.Address, 2000))
	if m.running[au.ID].gateway.(*gateway).packets != 1 {
		t.Fatal("unrelated group interrupted")
	}
	*now = now.Add(time.Second)
	m.Tick()
	m.Tick()
	if !old.closed {
		t.Fatal("old gateway not closed at deadline")
	}
	n := len(*events)
	m.Tick()
	if len(*events) != n+1 || m.running[br.ID].applied != "au" {
		t.Fatal("replacement not started")
	}
	for _, o := range m.Snapshot().Operations {
		if o.ID == op.ID && o.Phase != "completed" {
			t.Fatal("switch not completed")
		}
	}
}
func TestDeviceMoveWaitsForUDPIdle(t *testing.T) {
	m, _, _, _, now := fixture(t)
	br := group(t, m, 1, "br")
	au := group(t, m, 2, "au")
	dev, err := m.AddDevice(key(3), br.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	m.dispatcher.Forward(datagram(dev.Address, 1000))
	if _, err = m.MoveDevice(dev.ID, au.ID); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(9 * time.Second)
	m.Tick()
	if m.Snapshot().Devices[0].GroupID != br.ID {
		t.Fatal("moved before idle timeout")
	}
	*now = now.Add(time.Second)
	m.Tick()
	if m.Snapshot().Devices[0].GroupID != au.ID {
		t.Fatal("move not completed after idle")
	}
}

func TestCredentialIdentityUsesDerivedPublicKey(t *testing.T) {
	m, _, _, _, _ := fixture(t)
	if _, err := m.CreateCredential("one", key(1), "10.64.0.2", 0); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(key(1))
	raw[0] ^= 1
	equivalent := base64.StdEncoding.EncodeToString(raw)
	if _, err := m.CreateCredential("same key pair", equivalent, "10.64.0.3", 0); err == nil {
		t.Fatal("equivalent clamped key accepted as separate credential")
	}
}
