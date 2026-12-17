// Package control serializes desired-state changes and reconciles them with
// gateways. Packet forwarding remains independent of database and API work.
package control

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wlczak/vlastas-vpn/auth"
	"github.com/Wlczak/vlastas-vpn/metrics"
	"github.com/Wlczak/vlastas-vpn/routing"
	"github.com/Wlczak/vlastas-vpn/state"
	"github.com/Wlczak/vlastas-vpn/storage"
	"github.com/Wlczak/vlastas-vpn/vpn"
)

type Error struct {
	Code    int
	Message string
}

func (e *Error) Error() string       { return e.Message }
func bad(code int, msg string) error { return &Error{code, msg} }

type Repository interface {
	Load() (storage.Snapshot, error)
	Save(storage.Snapshot) error
}
type Catalog interface {
	Resolve(string) (state.MullvadServerLocation, error)
	View() state.CatalogView
}
type Factory func(vpn.VpnConfig, func([]byte)) (vpn.PacketGateway, error)
type GroupStatus struct {
	Pending         bool               `json:"pending"`
	PendingPhase    string             `json:"pending_phase,omitempty"`
	AssignedDevices int                `json:"assigned_devices"`
	ActiveDevices   int                `json:"active_devices"`
	Claimable       bool               `json:"claimable"`
	ClaimableAt     time.Time          `json:"claimable_at"`
	CleanupAt       time.Time          `json:"cleanup_at"`
	Stats           *vpn.UpstreamStats `json:"upstream,omitempty"`
	storage.Group
	Phase           string `json:"phase"`
	AppliedLocation string `json:"applied_location,omitempty"`
	Error           string `json:"error,omitempty"`
}
type runtime struct {
	gateway             vpn.PacketGateway
	phase, applied, err string
}
type Manager struct {
	usage             *metrics.Recorder
	lastFlush         time.Time
	previousRx        map[string]uint64
	previousHandshake map[string]time.Time
	policyMu          sync.Mutex
	accounts          *auth.Service
	blocked           map[string]bool
	revoking          map[string]bool
	activity          map[string]time.Time
	mu                sync.Mutex
	repo              Repository
	s                 storage.Snapshot
	catalog           Catalog
	dispatcher        *routing.Dispatcher
	peers             routing.Peers
	factory           Factory
	running           map[string]*runtime
	relayRetry        map[string]time.Time
	now               func() time.Time
	closing           bool
}

func id() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}
func clone(s storage.Snapshot) storage.Snapshot {
	out := s
	out.Credentials = append([]storage.Credential{}, s.Credentials...)
	out.Groups = append([]storage.Group{}, s.Groups...)
	out.Devices = append([]storage.Device{}, s.Devices...)
	out.Operations = append([]storage.Operation{}, s.Operations...)
	out.Settings = map[string]string{}
	for k, v := range s.Settings {
		out.Settings[k] = v
	}
	return out
}
func New(repo Repository, catalog Catalog, d *routing.Dispatcher, peers routing.Peers, factory Factory, identities ...*auth.Service) (*Manager, error) {
	s, err := repo.Load()
	if err != nil {
		return nil, err
	}
	if factory == nil {
		factory = vpn.StartGroup
	}
	m := &Manager{previousRx: map[string]uint64{}, previousHandshake: map[string]time.Time{}, blocked: map[string]bool{}, revoking: map[string]bool{}, activity: map[string]time.Time{}, repo: repo, s: s, catalog: catalog, dispatcher: d, peers: peers, factory: factory, running: map[string]*runtime{}, relayRetry: map[string]time.Time{}, now: time.Now}
	if len(identities) > 0 {
		m.accounts = identities[0]
		admin, err := m.accounts.FirstAdmin()
		if err != nil {
			return nil, err
		}
		if admin != "" {
			adopt(&m.s, admin, m.now())
		}
	}
	if err := m.initMetrics(); err != nil {
		return nil, err
	}
	for i := range m.s.Operations {
		if pending(m.s.Operations[i]) {
			m.s.Operations[i].Phase = "failed"
			m.s.Operations[i].Error = "interrupted by process restart"
		}
	}
	for _, g := range m.s.Groups {
		m.running[g.ID] = &runtime{phase: "stopped"}
		if g.Enabled {
			m.s.Operations = append(m.s.Operations, storage.Operation{ID: id(), Kind: "start", GroupID: g.ID, Phase: "starting"})
		}
	}
	if err = m.commit(m.s); err != nil {
		return nil, err
	}
	for _, dev := range m.s.Devices {
		if m.accounts != nil && dev.OwnerID != "" {
			if _, e := m.accounts.Account(dev.OwnerID); e != nil {
				m.blocked[dev.ID] = true
				continue
			}
		}
		if err = peers.AddPeer(dev.PublicKey, dev.Address); err != nil {
			return nil, fmt.Errorf("restore client peer: %w", err)
		}
		m.applyAssignment(dev, dev.GroupID)
	}
	m.dispatcher.RestoreAssignments()
	return m, nil
}
func pending(o storage.Operation) bool { return o.Phase != "completed" && o.Phase != "failed" }
func (m *Manager) commit(s storage.Snapshot) error {
	for i := range s.Operations {
		o := &s.Operations[i]
		if o.ResourceName == "" {
			if o.DeviceID != "" {
				for _, d := range s.Devices {
					if d.ID == o.DeviceID {
						o.ResourceName = d.Name
						break
					}
				}
			} else {
				for _, g := range s.Groups {
					if g.ID == o.GroupID {
						o.ResourceName = g.Name
						break
					}
				}
			}
		}
		if o.CreatedAt.IsZero() {
			o.CreatedAt = m.now()
		}
		if !pending(*o) && o.FinishedAt.IsZero() {
			o.FinishedAt = m.now()
		}
	}
	if err := m.repo.Save(s); err != nil {
		return bad(503, "configuration could not be persisted")
	}
	m.s = s
	return nil
}
func (m *Manager) mutable() error {
	if m.closing {
		return bad(503, "server is shutting down")
	}
	return nil
}
func (m *Manager) group(id string) (storage.Group, error) {
	for _, g := range m.s.Groups {
		if g.ID == id {
			return g, nil
		}
	}
	return storage.Group{}, bad(404, "group not found")
}
func (m *Manager) device(id string) (storage.Device, error) {
	for _, d := range m.s.Devices {
		if d.ID == id {
			return d, nil
		}
	}
	return storage.Device{}, bad(404, "device not found")
}
func (m *Manager) busy(group string) bool {
	if group == "" {
		return false
	}
	for _, o := range m.s.Operations {
		if !pending(o) {
			continue
		}
		if o.GroupID == group || ((o.Kind == "move" || o.Kind == "connect") && o.Target == group) {
			return true
		}
	}
	return false
}
func (m *Manager) snapshot() storage.Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := clone(m.s)
	for i := range s.Credentials {
		s.Credentials[i].PrivateKey = ""
	}
	for i := range s.Operations {
		o := &s.Operations[i]
		if o.Phase == "draining" {
			var ip netip.Addr
			if o.DeviceID != "" {
				d, _ := m.device(o.DeviceID)
				ip, _ = netip.ParseAddr(d.Address)
			}
			o.Remaining = m.dispatcher.Remaining(o.GroupID, ip)
		}
	}
	s.Settings = nil
	return s
}
func (m *Manager) groups() []GroupStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]GroupStatus, 0, len(m.s.Groups))
	for _, g := range m.s.Groups {
		r := m.running[g.ID]
		v := GroupStatus{Group: g, Phase: "stopped", Pending: m.busy(g.ID)}
		for _, o := range m.s.Operations {
			if o.GroupID == g.ID && o.DeviceID == "" && pending(o) {
				v.PendingPhase = o.Phase
				break
			}
		}
		if r != nil {
			v.Phase = r.phase
			v.AppliedLocation = r.applied
			v.Error = r.err
			if measured, ok := r.gateway.(interface {
				Stats() (vpn.UpstreamStats, error)
			}); ok {
				if stats, err := measured.Stats(); err == nil {
					v.Stats = &stats
				}
			}
		}
		m.decorate(&v)
		out = append(out, v)
	}
	return out
}
func (m *Manager) locations() state.CatalogView { return m.catalog.View() }
func validName(s string) bool                   { return strings.TrimSpace(s) != "" && len(s) <= 128 }
func (m *Manager) createCredential(name, key, address string, port uint16) (storage.Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.mutable(); err != nil {
		return storage.Credential{}, err
	}
	if !validName(name) {
		return storage.Credential{}, bad(400, "name is required (maximum 128 bytes)")
	}
	if vpn.ValidateKey(key) != nil {
		return storage.Credential{}, bad(400, "invalid private key")
	}
	ip, err := netip.ParseAddr(address)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
		return storage.Credential{}, bad(400, "assigned address must be unicast IPv4")
	}
	pub, _ := routing.PublicKey(key)
	for _, c := range m.s.Credentials {
		existing, _ := routing.PublicKey(c.PrivateKey)
		if existing == pub {
			return storage.Credential{}, bad(409, "credential already registered")
		}
	}
	if port == 0 {
		port = 51820
	}
	c := storage.Credential{ID: id(), Name: name, PrivateKey: key, Address: ip.String(), Port: port}
	s := clone(m.s)
	s.Credentials = append(s.Credentials, c)
	if err = m.commit(s); err != nil {
		return storage.Credential{}, err
	}
	c.PrivateKey = ""
	return c, nil
}
func (m *Manager) deleteCredential(cid string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.mutable(); err != nil {
		return err
	}
	for _, g := range m.s.Groups {
		if g.CredentialID == cid {
			return bad(409, "credential is assigned to a group")
		}
	}
	s := clone(m.s)
	for i, c := range s.Credentials {
		if c.ID == cid {
			s.Credentials = append(s.Credentials[:i], s.Credentials[i+1:]...)
			return m.commit(s)
		}
	}
	return bad(404, "credential not found")
}
func (m *Manager) createGroup(name, credential, hostname string, owner ...string) (storage.Group, storage.Operation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.mutable(); err != nil {
		return storage.Group{}, storage.Operation{}, err
	}
	if !validName(name) {
		return storage.Group{}, storage.Operation{}, bad(400, "name is required (maximum 128 bytes)")
	}
	found := false
	for _, c := range m.s.Credentials {
		found = found || c.ID == credential
	}
	if !found {
		return storage.Group{}, storage.Operation{}, bad(404, "credential not found")
	}
	for _, g := range m.s.Groups {
		if g.CredentialID == credential {
			return storage.Group{}, storage.Operation{}, bad(409, "credential is already assigned")
		}
	}
	if _, err := m.catalog.Resolve(hostname); err != nil {
		return storage.Group{}, storage.Operation{}, m.relayError()
	}
	uid := ""
	if len(owner) > 0 {
		uid = owner[0]
	}
	now := m.now()
	g := storage.Group{ID: id(), Name: name, CredentialID: credential, Location: hostname, Enabled: true, OwnerID: uid, CreatedAt: now, OwnedSince: now, OwnerActivity: now, LastActivity: now}
	o := storage.Operation{CreatedAt: m.now(), ResourceName: g.Name, ID: id(), Kind: "start", GroupID: g.ID, Phase: "starting", ActorID: uid}
	s := clone(m.s)
	s.Groups = append(s.Groups, g)
	s.Operations = append(s.Operations, o)
	if err := m.commit(s); err != nil {
		return storage.Group{}, storage.Operation{}, err
	}
	m.running[g.ID] = &runtime{phase: "starting"}
	return g, o, nil
}
func (m *Manager) relayError() error {
	if m.catalog.View().FetchedAt.IsZero() {
		return bad(503, "relay catalog unavailable")
	}
	return bad(400, "relay must be an active IPv4 WireGuard hostname")
}
func (m *Manager) groupAction(gid, kind, target string, actor ...string) (storage.Operation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	uid := ""
	if len(actor) > 0 {
		uid = actor[0]
	}
	return m.groupActionLocked(gid, kind, target, uid, nil)
}
func (m *Manager) groupActionLocked(gid, kind, target, actor string, device *storage.Device) (storage.Operation, error) {
	if err := m.mutable(); err != nil {
		return storage.Operation{}, err
	}
	g, err := m.group(gid)
	if err != nil {
		return storage.Operation{}, err
	}
	if m.busy(gid) {
		return storage.Operation{}, bad(409, "group has a pending operation")
	}
	if kind == "location" {
		if _, err = m.catalog.Resolve(target); err != nil {
			return storage.Operation{}, m.relayError()
		}
	}
	if kind != "location" && kind != "start" && kind != "stop" && kind != "delete" {
		return storage.Operation{}, bad(400, "invalid group action")
	}
	r := m.running[gid]
	if kind == "start" && r != nil && r.gateway != nil {
		return storage.Operation{}, bad(409, "group is already running")
	}
	o := storage.Operation{CreatedAt: m.now(), ResourceName: g.Name, ID: id(), Kind: kind, GroupID: gid, Target: target, Phase: "starting", ActorID: actor}
	if r != nil && r.gateway != nil {
		o.Phase = "draining"
		drain := 30 * time.Second
		if kind == "stop" || kind == "delete" {
			drain = 5 * time.Second
		}
		o.Deadline = m.now().Add(drain)
	} else if kind == "stop" || kind == "delete" {
		o.Phase = "stopping"
	}
	s := clone(m.s)
	if device != nil {
		for i := range s.Devices {
			if s.Devices[i].ID == device.ID {
				s.Devices[i].LocationPreference = device.LocationPreference
				break
			}
		}
	}
	for i := range s.Groups {
		if s.Groups[i].ID == g.ID {
			if kind == "location" {
				s.Groups[i].Location = target
			}
			s.Groups[i].Enabled = kind != "stop" && kind != "delete"
		}
	}
	s.Operations = append(s.Operations, o)
	if err = m.commit(s); err != nil {
		return storage.Operation{}, err
	}
	if o.Phase == "draining" {
		m.dispatcher.BeginGroupDrain(gid)
	}
	if r == nil {
		r = &runtime{}
		m.running[gid] = r
	}
	r.phase = o.Phase
	r.err = ""
	return o, nil
}
func clientAddress(text string) (netip.Addr, error) {
	a, e := netip.ParseAddr(text)
	if e != nil || !a.Is4() || !netip.MustParsePrefix("10.1.0.0/24").Contains(a) {
		return netip.Addr{}, bad(400, "client address must be in 10.1.0.0/24")
	}
	last := a.As4()[3]
	if last < 2 || last == 255 {
		return netip.Addr{}, bad(400, "reserved client address")
	}
	return a, nil
}
func (m *Manager) addDevice(key, gid, address string, owner ...string) (storage.Device, error) {
	uid, name := "", ""
	if len(owner) > 0 {
		uid = owner[0]
	}
	if len(owner) > 1 {
		name = owner[1]
	}
	return m.registerDevice(key, gid, address, uid, name, nil)
}

func (m *Manager) registerDevice(key, gid, address, uid, name string, preferred *storage.LocationPreference) (storage.Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.mutable(); err != nil {
		return storage.Device{}, err
	}
	if vpn.ValidateKey(key) != nil {
		return storage.Device{}, bad(400, "invalid public key")
	}
	serverPublic, _ := routing.PublicKey(m.s.Settings["down_private_key"])
	if key == serverPublic {
		return storage.Device{}, bad(400, "client public key must differ from server key")
	}
	var preference storage.LocationPreference
	if gid != "" {
		g, err := m.group(gid)
		if err != nil {
			return storage.Device{}, err
		}
		preference.Hostname = g.Location
	}
	if preferred != nil {
		preference = normalizePreference(*preferred)
		if err := m.validatePreference(preference); err != nil {
			return storage.Device{}, err
		}
	}
	if m.busy(gid) {
		return storage.Device{}, bad(409, "group has a pending operation")
	}
	for _, d := range m.s.Devices {
		if d.PublicKey == key {
			return storage.Device{}, bad(409, "public key already registered")
		}
	}
	used := map[string]bool{}
	for _, d := range m.s.Devices {
		used[d.Address] = true
	}
	if address == "" {
		for i := 2; i < 255; i++ {
			candidate := fmt.Sprintf("10.1.0.%d", i)
			if !used[candidate] {
				address = candidate
				break
			}
		}
		if address == "" {
			return storage.Device{}, bad(409, "client address pool exhausted")
		}
	}
	ip, err := clientAddress(address)
	if err != nil {
		return storage.Device{}, err
	}
	address = ip.String()
	if used[address] {
		return storage.Device{}, bad(409, "client address already assigned")
	}
	if name == "" {
		name = "Device"
	}
	d := storage.Device{ID: id(), PublicKey: key, Address: address, GroupID: gid, OwnerID: uid, Name: name, LocationPreference: preference}
	if err = m.peers.AddPeer(key, address); err != nil {
		return storage.Device{}, bad(503, "could not configure peer")
	}
	s := clone(m.s)
	s.Devices = append(s.Devices, d)
	if err = m.commit(s); err != nil {
		_ = m.peers.RemovePeer(key)
		return storage.Device{}, err
	}
	m.applyAssignment(d, gid)
	return d, nil
}
func (m *Manager) revokeDevice(did string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.mutable(); err != nil {
		return err
	}
	d, err := m.device(did)
	if err != nil {
		return err
	}
	m.dispatcher.Revoke(netip.MustParseAddr(d.Address))
	m.revoking[d.ID] = true
	delete(m.activity, d.ID)
	delete(m.previousRx, d.ID)
	delete(m.previousHandshake, d.ID)
	if err = m.peers.RemovePeer(d.PublicKey); err != nil {
		return bad(503, "peer blocked but removal failed; retry revocation")
	}
	s := clone(m.s)
	for i, v := range s.Devices {
		if v.ID == did {
			s.Devices = append(s.Devices[:i], s.Devices[i+1:]...)
			break
		}
	}
	for i := range s.Operations {
		if s.Operations[i].DeviceID == did && pending(s.Operations[i]) {
			s.Operations[i].Phase = "failed"
			s.Operations[i].Error = "device revoked"
		}
	}
	if err = m.commit(s); err != nil {
		return err
	}
	delete(m.revoking, d.ID)
	return nil
}
func (m *Manager) moveDevice(did, target string, actor ...string) (storage.Operation, error) {
	return m.queueDeviceMove(did, target, "move", actor...)
}

func (m *Manager) queueDeviceMove(did, target, kind string, actor ...string) (storage.Operation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.mutable(); err != nil {
		return storage.Operation{}, err
	}
	d, err := m.device(did)
	if err != nil {
		return storage.Operation{}, err
	}
	for _, op := range m.s.Operations {
		if op.DeviceID == did && pending(op) {
			return storage.Operation{}, bad(409, "device has a pending operation")
		}
	}
	if target != "" {
		if _, err = m.group(target); err != nil {
			return storage.Operation{}, err
		}
	}
	if d.GroupID == target && (target != "" || d.AutoConnectPaused == (kind == "disconnect")) {
		return storage.Operation{}, bad(409, "device already belongs to group")
	}
	if m.busy(d.GroupID) || m.busy(target) {
		return storage.Operation{}, bad(409, "source or destination group is busy")
	}
	r := m.running[target]
	if target != "" && (r == nil || r.gateway == nil) {
		return storage.Operation{}, bad(409, "destination group is not running")
	}
	uid := ""
	if len(actor) > 0 {
		uid = actor[0]
	}
	o := storage.Operation{CreatedAt: m.now(), ResourceName: d.Name, ActorID: uid, ID: id(), Kind: kind, DeviceID: did, GroupID: d.GroupID, Target: target, Phase: "draining", Deadline: m.now().Add(30 * time.Second)}
	if kind == "disconnect" {
		o.Deadline = m.now().Add(5 * time.Second)
	}
	s := clone(m.s)
	s.Operations = append(s.Operations, o)
	if err = m.commit(s); err != nil {
		return storage.Operation{}, err
	}
	m.dispatcher.BeginDeviceDrain(netip.MustParseAddr(d.Address))
	return o, nil
}

// Tick advances persisted operations. Call from one reconciliation worker.
func (m *Manager) Tick() {
	m.policyMu.Lock()
	defer m.policyMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closing {
		return
	}
	for i := range m.s.Operations {
		if pending(m.s.Operations[i]) {
			m.advance(i)
		}
	}
	m.autoConnectDevices()
}
func (m *Manager) transition(index int, phase, detail string) bool {
	s := clone(m.s)
	s.Operations[index].Phase = phase
	s.Operations[index].Error = detail
	return m.commit(s) == nil
}
func (m *Manager) beginConnectDrain(i int, d storage.Device) {
	s := clone(m.s)
	s.Operations[i].Phase = "draining"
	s.Operations[i].Deadline = m.now().Add(30 * time.Second)
	if m.commit(s) == nil {
		m.dispatcher.BeginDeviceDrain(netip.MustParseAddr(d.Address))
	}
}
func (m *Manager) advance(i int) {
	o := m.s.Operations[i]
	r := m.running[o.GroupID]
	if o.Kind == "connect" && o.Phase == "waiting" {
		m.advanceConnect(i, o)
		return
	}
	if o.Phase == "draining" {
		var ip netip.Addr
		if o.DeviceID != "" {
			d, err := m.device(o.DeviceID)
			if err != nil {
				_ = m.transition(i, "failed", "device missing")
				return
			}
			ip = netip.MustParseAddr(d.Address)
		}
		if m.now().Before(o.Deadline) && m.dispatcher.Remaining(o.GroupID, ip) > 0 {
			return
		}
		if o.Kind == "move" || o.Kind == "disconnect" || o.Kind == "connect" {
			d, _ := m.device(o.DeviceID)
			s := clone(m.s)
			m.setAssignment(&s, d, o.Target)
			for j := range s.Devices {
				if s.Devices[j].ID != d.ID {
					continue
				}
				s.Devices[j].AutoConnectPaused = o.Kind == "disconnect"
				if o.Kind == "move" && o.Target != "" {
					target, _ := m.group(o.Target)
					s.Devices[j].LocationPreference = storage.LocationPreference{Hostname: target.Location}
				}
				break
			}
			s.Operations[i].Phase = "completed"
			cleanup := false
			if o.Kind == "disconnect" || o.Kind == "connect" {
				cleanup = m.queueEmptyGroupCleanup(&s, o.GroupID, o.ActorID, o.Kind == "connect")
			}
			// Persist the detach and queue cleanup under the same lock used by device joins.
			if m.commit(s) == nil {
				if cleanup && r != nil {
					r.phase = "stopping"
				}
				d.AutoConnectPaused = o.Kind == "disconnect"
				m.applyAssignment(d, o.Target)
			}
			return
		}
		if !m.transition(i, "stopping", "") {
			return
		}
		if r != nil {
			r.phase = "stopping"
		}
		return
	}
	if o.Phase == "stopping" {
		reason := "disconnected"
		if o.Kind == "location" {
			reason = "destination_changed"
		}
		m.dispatcher.Detach(o.GroupID, reason)
		if r != nil && r.gateway != nil {
			r.gateway.Close()
			r.gateway = nil
			r.applied = ""
		}
		if o.Kind == "stop" || o.Kind == "delete" {
			s := clone(m.s)
			s.Operations[i].Phase = "completed"
			if o.Kind == "delete" {
				m.unassign(&s, o.GroupID)
				for j, g := range s.Groups {
					if g.ID == o.GroupID {
						s.Groups = append(s.Groups[:j], s.Groups[j+1:]...)
						break
					}
				}
			}
			before := clone(m.s)
			if m.commit(s) == nil {
				if o.Kind == "delete" {
					m.detachDeletedDevices(before, o.GroupID)
				}
				if r != nil {
					r.phase = "stopped"
				}
				if o.Kind == "delete" {
					delete(m.running, o.GroupID)
				}
			}
			return
		}
		if m.transition(i, "starting", "") && r != nil {
			r.phase = "starting"
		}
		return
	}
	if o.Phase == "starting" {
		if r == nil {
			r = &runtime{phase: "starting"}
			m.running[o.GroupID] = r
		}
		g, err := m.group(o.GroupID)
		if err != nil {
			_ = m.transition(i, "failed", "group missing")
			return
		}
		l, err := m.catalog.Resolve(g.Location)
		if err != nil {
			m.delayRelayRetry(g)
			r.phase = "failed"
			r.err = "requested relay unavailable"
			_ = m.transition(i, "failed", r.err)
			return
		}
		var c storage.Credential
		for _, v := range m.s.Credentials {
			if v.ID == g.CredentialID {
				c = v
				break
			}
		}
		gen := m.dispatcher.Generation()
		gateway, err := m.factory(vpn.VpnConfig{UpPrivateKey: c.PrivateKey, UpPeerPublicKey: l.Pubkey, UpEndpoint: net.JoinHostPort(l.IPv4AddrIn, fmt.Sprint(c.Port)), UpAllowedIP: "0.0.0.0/0", UpPersistentKeepaliveInterval: "25", UpInterfaceIp: c.Address}, func(p []byte) { m.dispatcher.Receive(g.ID, gen, p) })
		if err != nil {
			m.delayRelayRetry(g)
			r.phase = "failed"
			r.err = "gateway startup failed"
			_ = m.transition(i, "failed", r.err)
			return
		}
		if !m.transition(i, "completed", "") {
			gateway.Close()
			r.phase = "failed"
			r.err = "could not persist gateway startup"
			return
		}
		r.gateway = gateway
		delete(m.relayRetry, g.Location)
		r.phase = "connected"
		r.applied = g.Location
		r.err = ""
		m.dispatcher.Attach(g.ID, gen, gateway, l.Hostname)
	}
}
func (m *Manager) BeginShutdown() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closing = true
	for gid := range m.running {
		m.dispatcher.BeginGroupDrain(gid)
	}
}
func (m *Manager) Drained() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for gid := range m.running {
		if m.dispatcher.Remaining(gid, netip.Addr{}) > 0 {
			return false
		}
	}
	return true
}
func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closing = true
	for gid, r := range m.running {
		m.dispatcher.Detach(gid)
		if r.gateway != nil {
			r.gateway.Close()
			r.gateway = nil
		}
	}
}

func (m *Manager) serverInfo() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	pub, _ := routing.PublicKey(m.s.Settings["down_private_key"])
	port, _ := strconv.Atoi(m.s.Settings["listen_port"])
	return map[string]any{"public_key": pub, "listen_port": port, "client_network": "10.1.0.0/24", "mtu": 1420, "public_endpoint": m.s.Settings["public_endpoint"]}
}
