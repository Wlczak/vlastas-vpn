package control

import (
	"database/sql"
	"errors"
	"github.com/Wlczak/vlastas-vpn/metrics"
	"net"
	"regexp"
	"strconv"
	"time"
)

type Settings struct {
	CleanupTimeout string            `json:"cleanup_timeout"`
	PublicEndpoint string            `json:"public_endpoint"`
	RetentionDays  int               `json:"usage_retention_days"`
	Deployment     map[string]string `json:"deployment"`
}
type Statistics struct {
	Live                 metrics.Live     `json:"live"`
	History              []metrics.Series `json:"history"`
	ActiveDevices        int              `json:"active_devices"`
	AssignedDevices      int              `json:"assigned_devices"`
	Connections          int              `json:"connections"`
	AvailableCredentials int              `json:"available_credentials"`
}

func (m *Manager) initMetrics() {
	if db, ok := m.repo.(interface{ Database() *sql.DB }); ok {
		m.usage = metrics.New(db.Database())
		m.usage.Observe(nil, m.now())
		m.lastFlush = m.now()
	}
}
func (a *Access) Settings() (Settings, error) {
	_, done, err := a.lock(true)
	defer done()
	if err != nil {
		return Settings{}, err
	}
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	return a.m.settings(), nil
}
func (m *Manager) settings() Settings {
	return Settings{CleanupTimeout: m.cleanupTimeout().String(), PublicEndpoint: m.s.Settings["public_endpoint"], RetentionDays: 30, Deployment: map[string]string{"api_address": m.s.Settings["api_address"], "database_path": m.s.Settings["database_path"], "wireguard_port": m.s.Settings["listen_port"]}}
}

var hostName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$`)

func (a *Access) UpdateSettings(cleanup, endpoint *string) (Settings, error) {
	_, done, err := a.lock(true)
	defer done()
	if err != nil {
		return Settings{}, err
	}
	m := a.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if err = m.mutable(); err != nil {
		return Settings{}, err
	}
	s := clone(m.s)
	if cleanup != nil {
		d, e := time.ParseDuration(*cleanup)
		if e != nil || d < 3*time.Minute || d > 24*time.Hour {
			return Settings{}, bad(400, "cleanup timeout must be between 3m and 24h")
		}
		s.Settings["cleanup_timeout"] = d.String()
	}
	if endpoint != nil {
		if *endpoint != "" {
			host, port, e := net.SplitHostPort(*endpoint)
			p, e2 := strconv.ParseUint(port, 10, 16)
			if e != nil || e2 != nil || p == 0 || (net.ParseIP(host) == nil && !hostName.MatchString(host)) {
				return Settings{}, bad(400, "public endpoint must be a hostname or IP with UDP port")
			}
		}
		s.Settings["public_endpoint"] = *endpoint
	}
	if err = m.commit(s); err != nil {
		return Settings{}, err
	}
	return m.settings(), nil
}
func (a *Access) Statistics(user, group string) (Statistics, error) {
	_, done, err := a.lock(true)
	defer done()
	if err != nil {
		return Statistics{}, err
	}
	m := a.m
	if m.usage == nil {
		return Statistics{}, bad(503, "usage repository unavailable")
	}
	history, err := m.usage.History(m.now(), user, group)
	if err != nil {
		return Statistics{}, bad(503, "usage history unavailable")
	}
	s := m.snapshot()
	out := Statistics{Live: m.usage.LiveFor(user, group), History: history, Connections: len(s.Groups), AvailableCredentials: len(s.Credentials) - len(s.Groups)}
	for _, d := range s.Devices {
		if (user == "" || d.OwnerID == user) && (group == "" || d.GroupID == group) {
			if d.GroupID != "" {
				out.AssignedDevices++
			}
			if seen := m.activity[d.ID]; !m.blocked[d.ID] && !seen.IsZero() && m.now().Sub(seen) < ActiveWindow {
				out.ActiveDevices++
			}
		}
	}
	return out, nil
}
func (m *Manager) Maintenance() error {
	var errs []error
	if err := m.SyncAccounts(); err != nil {
		errs = append(errs, err)
	}
	if err := m.Cleanup(); err != nil {
		errs = append(errs, err)
	}
	if m.usage != nil {
		m.usage.Observe(m.dispatcher.TakeUsage(), m.now())
		if m.now().Sub(m.lastFlush) >= time.Minute {
			if err := m.usage.Flush(m.now()); err != nil {
				errs = append(errs, bad(503, "usage persistence unavailable"))
			} else {
				m.lastFlush = m.now()
			}
			if m.accounts != nil {
				if err := m.accounts.Prune(); err != nil {
					errs = append(errs, bad(503, "authentication cleanup unavailable"))
				}
			}
		}
	}
	return errors.Join(errs...)
}
func (m *Manager) FlushUsage() error {
	if m.usage == nil {
		return nil
	}
	m.usage.Observe(m.dispatcher.TakeUsage(), m.now())
	if err := m.usage.Flush(m.now()); err != nil {
		return err
	}
	return m.usage.Flush(m.now())
}
