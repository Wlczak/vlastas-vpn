package control

import (
	"database/sql"
	"errors"
	"github.com/Wlczak/vlastas-vpn/metrics"
	"github.com/Wlczak/vlastas-vpn/routing"
	"net"
	"net/netip"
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
	FlowLimitDrops       uint64           `json:"flow_limit_drops"`
}

func (m *Manager) initMetrics() error {
	if db, ok := m.repo.(interface{ Database() *sql.DB }); ok {
		m.usage = metrics.New(db.Database())
		sessions, err := m.usage.OpenSessions()
		if err != nil {
			return err
		}
		m.dispatcher.RestoreSessions(sessions)
		m.usage.Observe(nil, m.now())
		m.lastFlush = m.now()
	}
	return nil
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
	return Settings{CleanupTimeout: m.cleanupTimeout().String(), PublicEndpoint: m.s.Settings["public_endpoint"], RetentionDays: metrics.RetentionDays, Deployment: map[string]string{"api_address": m.s.Settings["api_address"], "database_path": m.s.Settings["database_path"], "wireguard_port": m.s.Settings["listen_port"]}}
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
	return a.StatisticsFor(user, group, "", 30)
}
func (a *Access) StatisticsFor(user, group, device string, days int) (Statistics, error) {
	return a.statistics(user, group, device, days, false)
}

// UsageReport aggregates in SQLite rather than materializing a year of buckets.
func (a *Access) UsageReport(user, group, device string, days int) (Statistics, error) {
	return a.statistics(user, group, device, days, true)
}
func (a *Access) statistics(user, group, device string, days int, aggregate bool) (Statistics, error) {
	if days < 1 || days > metrics.RetentionDays {
		return Statistics{}, bad(400, "history range must be 1–365 days")
	}
	_, done, err := a.lock(true)
	defer done()
	if err != nil {
		return Statistics{}, err
	}
	m := a.m
	if m.usage == nil {
		return Statistics{}, bad(503, "usage repository unavailable")
	}
	var history []metrics.Series
	if aggregate {
		history, err = m.usage.SummaryFor(m.now(), user, group, device, days)
	} else {
		history, err = m.usage.HistoryFor(m.now(), user, group, device, days)
	}
	if err != nil {
		return Statistics{}, bad(503, "usage history unavailable")
	}
	s := m.snapshot()
	out := Statistics{Live: m.usage.LiveForDevice(user, group, device), History: history, Connections: len(s.Groups), AvailableCredentials: len(s.Credentials) - len(s.Groups)}
	for _, d := range s.Devices {
		if (user == "" || d.OwnerID == user) && (group == "" || d.GroupID == group) && (device == "" || d.ID == device) {
			out.FlowLimitDrops += m.dispatcher.FlowLimitDrops(netip.MustParseAddr(d.Address), d.ID)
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
		if err := m.pruneHistory(); err != nil {
			errs = append(errs, err)
		}
		m.usage.Observe(m.dispatcher.TakeUsage(), m.now())
		m.usage.ObserveSessions(m.dispatcher.TakeSessions())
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
	m.usage.ObserveSessions(m.dispatcher.TakeSessions())
	if err := m.usage.Flush(m.now()); err != nil {
		return err
	}
	return m.usage.Flush(m.now())
}

func (m *Manager) pruneHistory() error {
	m.policyMu.Lock()
	defer m.policyMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	due, err := m.usage.CleanupDue(m.now())
	if err != nil || !due {
		return err
	}
	s := clone(m.s)
	s.Operations = nil
	cutoff := m.now().Add(-metrics.RetentionDays * 24 * time.Hour)
	for _, o := range m.s.Operations {
		if pending(o) || o.FinishedAt.IsZero() || !o.FinishedAt.Before(cutoff) {
			s.Operations = append(s.Operations, o)
		}
	}
	if len(s.Operations) != len(m.s.Operations) {
		if err = m.commit(s); err != nil {
			return err
		}
	}
	return m.usage.Prune(m.now())
}

func (a *Access) ReportingResources() ([]metrics.Resource, error) {
	_, done, err := a.lock(true)
	defer done()
	if err != nil {
		return nil, err
	}
	if a.m.usage == nil {
		return nil, bad(503, "usage repository unavailable")
	}
	return a.m.usage.Resources(a.m.now())
}

func (a *Access) TrafficTotals() (uint64, uint64, error) {
	_, done, err := a.lock(true)
	defer done()
	if err != nil {
		return 0, 0, err
	}
	if a.m.usage == nil {
		return 0, 0, bad(503, "usage repository unavailable")
	}
	return a.m.usage.Totals(a.m.now())
}

func (a *Access) DeviceSessions(user, group, device string, days int) ([]routing.Session, error) {
	if device == "" || days < 1 || days > metrics.RetentionDays {
		return nil, bad(400, "select a device and a history range of 1–365 days")
	}
	_, done, err := a.lock(true)
	defer done()
	if err != nil {
		return nil, err
	}
	if a.m.usage == nil {
		return nil, bad(503, "session history unavailable")
	}
	sessions, err := a.m.usage.Sessions(a.m.now(), user, group, device, days)
	if err != nil {
		return nil, bad(503, "session history unavailable")
	}
	return sessions, nil
}
