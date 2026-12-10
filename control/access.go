package control

import (
	"github.com/Wlczak/vlastas-vpn/auth"
	"github.com/Wlczak/vlastas-vpn/state"
	"github.com/Wlczak/vlastas-vpn/storage"
	"net/netip"
	"time"
)

// Access is the only public resource-management interface. It resolves the
// account again for every operation; caller-supplied roles are never trusted.
type Access struct {
	m    *Manager
	user string
}

func (m *Manager) For(user string) *Access { return &Access{m, user} }
func (a *Access) lock(admin bool) (auth.Account, func(), error) {
	a.m.policyMu.Lock()
	if a.m.accounts == nil {
		a.m.policyMu.Unlock()
		return auth.Account{}, func() {}, bad(503, "account service unavailable")
	}
	u, err := a.m.accounts.Account(a.user)
	if err == nil && admin && u.Role != "admin" {
		err = bad(403, "administrator required")
	}
	if err != nil {
		a.m.policyMu.Unlock()
		return u, func() {}, err
	}
	return u, a.m.policyMu.Unlock, nil
}
func (a *Access) Credentials() ([]storage.Credential, error) {
	_, done, err := a.lock(true)
	defer done()
	if err != nil {
		return nil, err
	}
	return a.m.snapshot().Credentials, nil
}
func (a *Access) CreateCredential(name, key, address string, port uint16) (storage.Credential, error) {
	_, done, err := a.lock(true)
	defer done()
	if err != nil {
		return storage.Credential{}, err
	}
	return a.m.createCredential(name, key, address, port)
}
func (a *Access) DeleteCredential(id string) error {
	_, done, err := a.lock(true)
	defer done()
	if err != nil {
		return err
	}
	return a.m.deleteCredential(id)
}
func (a *Access) Groups() ([]GroupStatus, error) {
	u, done, err := a.lock(false)
	defer done()
	if err != nil {
		return nil, err
	}
	out := a.m.groups()
	if u.Role != "admin" {
		for i := range out {
			out[i].CredentialID = ""
			out[i].Stats = nil
		}
	}
	return out, nil
}
func (a *Access) Devices() ([]DeviceStatus, error) {
	u, done, err := a.lock(false)
	defer done()
	if err != nil {
		return nil, err
	}
	out := []DeviceStatus{}
	for _, d := range a.m.snapshot().Devices {
		if u.Role == "admin" || d.OwnerID == u.ID {
			seen := a.m.activity[d.ID]
			out = append(out, DeviceStatus{Device: d, LastSeen: seen, Active: !a.m.blocked[d.ID] && !seen.IsZero() && a.m.now().Sub(seen) < ActiveWindow})
		}
	}
	return out, nil
}
func (a *Access) Operations() ([]storage.Operation, error) {
	u, done, err := a.lock(false)
	defer done()
	if err != nil {
		return nil, err
	}
	s := a.m.snapshot()
	owned := map[string]bool{}
	for _, g := range s.Groups {
		if g.OwnerID == u.ID {
			owned[g.ID] = true
		}
	}
	out := []storage.Operation{}
	for _, o := range s.Operations {
		if !o.FinishedAt.IsZero() && o.FinishedAt.Before(a.m.now().Add(-365*24*time.Hour)) {
			continue
		}
		if u.Role == "admin" || o.ActorID == u.ID || owned[o.GroupID] {
			out = append(out, o)
		}
	}
	return out, nil
}
func (a *Access) Locations() (state.CatalogView, error) {
	_, done, err := a.lock(false)
	defer done()
	if err != nil {
		return state.CatalogView{}, err
	}
	return a.m.locations(), nil
}
func (a *Access) ServerInfo() (map[string]any, error) {
	_, done, err := a.lock(false)
	defer done()
	if err != nil {
		return nil, err
	}
	return a.m.serverInfo(), nil
}
func (a *Access) Pool() (map[string]int, error) {
	_, done, err := a.lock(false)
	defer done()
	if err != nil {
		return nil, err
	}
	s := a.m.snapshot()
	return map[string]int{"available": len(s.Credentials) - len(s.Groups), "total": len(s.Credentials)}, nil
}
func (a *Access) CreateGroup(name, credential, hostname string) (storage.Group, storage.Operation, error) {
	u, done, err := a.lock(false)
	defer done()
	if err != nil {
		return storage.Group{}, storage.Operation{}, err
	}
	s := a.m.snapshot()
	if credential != "" && u.Role != "admin" {
		return storage.Group{}, storage.Operation{}, bad(403, "credential selection is administrator-only")
	}
	if credential == "" {
		used := map[string]bool{}
		for _, g := range s.Groups {
			used[g.CredentialID] = true
		}
		for _, c := range s.Credentials {
			if !used[c.ID] {
				credential = c.ID
				break
			}
		}
		if credential == "" {
			return storage.Group{}, storage.Operation{}, bad(409, "no upstream credentials available")
		}
	}
	return a.m.createGroup(name, credential, hostname, u.ID)
}
func (a *Access) GroupAction(gid, kind, target string, force bool) (storage.Operation, error) {
	u, done, err := a.lock(false)
	defer done()
	if err != nil {
		return storage.Operation{}, err
	}
	if force && u.Role != "admin" {
		return storage.Operation{}, bad(403, "administrator required for force")
	}
	var group storage.Group
	for _, g := range a.m.snapshot().Groups {
		if g.ID == gid {
			group = g
			break
		}
	}
	if group.ID == "" {
		return storage.Operation{}, bad(404, "group not found")
	}
	if u.Role != "admin" && group.OwnerID != u.ID {
		return storage.Operation{}, bad(403, "connection owner required")
	}
	if err = a.m.sampleActivity(); err != nil {
		return storage.Operation{}, err
	}
	if (kind == "location" || kind == "delete" || kind == "stop") && !force && a.m.foreignActive(gid, u.ID) {
		return storage.Operation{}, bad(409, "another user's device is active; administrator force is required")
	}
	return a.m.groupAction(gid, kind, target, u.ID)
}
func (a *Access) deviceOwner(u auth.Account, id string) error {
	for _, d := range a.m.snapshot().Devices {
		if d.ID == id {
			if u.Role == "admin" || d.OwnerID == u.ID {
				return nil
			}
			return bad(404, "device not found")
		}
	}
	return bad(404, "device not found")
}
func (a *Access) AddDevice(key, gid, address, name string, preferred ...*storage.LocationPreference) (storage.Device, error) {
	u, done, err := a.lock(false)
	defer done()
	if err != nil {
		return storage.Device{}, err
	}
	if name != "" && !validName(name) {
		return storage.Device{}, bad(400, "invalid device name")
	}
	var preference *storage.LocationPreference
	if len(preferred) > 0 {
		preference = preferred[0]
	}
	return a.m.registerDevice(key, gid, address, u.ID, name, preference)
}
func (a *Access) RenameDevice(id, name string) error {
	return a.UpdateDevice(id, &name, nil)
}

func (a *Access) UpdateDevice(id string, name *string, preferred *storage.LocationPreference) error {
	u, done, err := a.lock(false)
	defer done()
	if err != nil {
		return err
	}
	if err = a.deviceOwner(u, id); err != nil {
		return err
	}
	if name != nil && !validName(*name) {
		return bad(400, "invalid device name")
	}
	if name == nil && preferred == nil {
		return bad(400, "provide a device name or location preference")
	}
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	if err = a.m.mutable(); err != nil {
		return err
	}
	var preference storage.LocationPreference
	if preferred != nil {
		preference = normalizePreference(*preferred)
		if err = a.m.validatePreference(preference); err != nil {
			return err
		}
	}
	s := clone(a.m.s)
	for i := range s.Devices {
		d := &s.Devices[i]
		if d.ID != id {
			continue
		}
		if name != nil {
			d.Name = *name
		}
		if preferred != nil {
			d.LocationPreference = preference
		}
		break
	}
	return a.m.commit(s)
}
func (a *Access) RevokeDevice(id string) error {
	u, done, err := a.lock(false)
	defer done()
	if err != nil {
		return err
	}
	if err = a.deviceOwner(u, id); err != nil {
		return err
	}
	return a.m.revokeDevice(id)
}
func (a *Access) MoveDevice(id, target string) (storage.Operation, error) {
	u, done, err := a.lock(false)
	defer done()
	if err != nil {
		return storage.Operation{}, err
	}
	if err = a.deviceOwner(u, id); err != nil {
		return storage.Operation{}, err
	}
	return a.m.moveDevice(id, target, u.ID)
}

// DisconnectDevice only authorizes removal through the caller's own device.
func (a *Access) DisconnectDevice(id string) (storage.Operation, error) {
	u, done, err := a.lock(false)
	defer done()
	if err != nil {
		return storage.Operation{}, err
	}
	if err = a.deviceOwner(u, id); err != nil {
		return storage.Operation{}, err
	}
	return a.m.queueDeviceMove(id, "", "disconnect", u.ID)
}

func adopt(s *storage.Snapshot, admin string, now time.Time) {
	for i := range s.Groups {
		g := &s.Groups[i]
		if g.OwnerID == "" {
			g.OwnerID = admin
			g.OwnedSince = now
			g.OwnerActivity = now
			if g.LastActivity.IsZero() {
				g.LastActivity = now
			}
			if g.CreatedAt.IsZero() {
				g.CreatedAt = now
			}
		}
	}
	for i := range s.Devices {
		if s.Devices[i].OwnerID == "" {
			s.Devices[i].OwnerID = admin
			if s.Devices[i].Name == "" {
				s.Devices[i].Name = "Device"
			}
		}
	}
}
func (m *Manager) AdoptLegacy(admin string) error {
	m.policyMu.Lock()
	defer m.policyMu.Unlock()
	u, err := m.accounts.Account(admin)
	if err != nil || u.Role != "admin" {
		return bad(403, "administrator required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s := clone(m.s)
	adopt(&s, admin, m.now())
	if err = m.commit(s); err != nil {
		return err
	}
	for _, d := range s.Devices {
		m.dispatcher.SetOwner(netip.MustParseAddr(d.Address), d.OwnerID)
	}
	return nil
}

// SyncAccounts closes the routing path before removing disabled client peers.
func (m *Manager) SyncAccounts() error {
	m.policyMu.Lock()
	defer m.policyMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.accounts == nil {
		return nil
	}
	for _, d := range m.s.Devices {
		if d.OwnerID == "" || m.revoking[d.ID] {
			continue
		}
		_, err := m.accounts.Account(d.OwnerID)
		ip := netip.MustParseAddr(d.Address)
		if err != nil {
			m.dispatcher.Revoke(ip)
			m.blocked[d.ID] = true
			delete(m.activity, d.ID)
			delete(m.previousRx, d.ID)
			delete(m.previousHandshake, d.ID)
			if e := m.peers.RemovePeer(d.PublicKey); e != nil {
				return bad(503, "disabled device blocked; peer removal failed")
			}
		} else if m.blocked[d.ID] {
			if err = m.peers.AddPeer(d.PublicKey, d.Address); err != nil {
				return bad(503, "peer restoration failed")
			}
			delete(m.blocked, d.ID)
			m.applyAssignment(d, d.GroupID)
		}
	}
	return nil
}
