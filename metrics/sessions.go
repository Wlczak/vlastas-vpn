package metrics

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/Wlczak/vlastas-vpn/routing"
)

func (r *Recorder) ObserveSessions(sessions []routing.Session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pendingSessions = append(r.pendingSessions, sessions...)
}

func saveSessions(tx *sql.Tx, sessions []routing.Session) error {
	for _, s := range sessions {
		payload, err := json.Marshal(s)
		if err != nil {
			return err
		}
		var ended *int64
		if s.EndedAt != nil {
			stamp := s.EndedAt.UnixNano()
			ended = &stamp
		}
		if _, err := tx.Exec(`INSERT INTO device_sessions(id,device_id,user_id,group_id,started,ended,revision,details)
			VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET ended=excluded.ended,
			revision=excluded.revision,details=excluded.details WHERE excluded.revision>device_sessions.revision`,
			s.ID, s.DeviceID, s.UserID, s.GroupID, s.StartedAt.UnixNano(), ended, s.Revision, payload); err != nil {
			return err
		}
	}
	return nil
}

func (r *Recorder) OpenSessions() ([]routing.Session, error) {
	return r.readSessions(" WHERE ended IS NULL")
}

func (r *Recorder) Sessions(now time.Time, user, group, device string, days int) ([]routing.Session, error) {
	return r.readSessions(` WHERE device_id=? AND (?='' OR user_id=?) AND (?='' OR group_id=?)
		AND started<=? AND (ended IS NULL OR ended>=?) ORDER BY started DESC,id DESC`,
		device, user, user, group, group, now.UnixNano(), now.Add(-time.Duration(days)*24*time.Hour).UnixNano())
}

func (r *Recorder) readSessions(where string, args ...any) ([]routing.Session, error) {
	rows, err := r.db.Query("SELECT details,revision FROM device_sessions"+where, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	sessions := []routing.Session{}
	for rows.Next() {
		var s routing.Session
		var payload []byte
		var revision uint64
		if err := rows.Scan(&payload, &revision); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(payload, &s); err != nil {
			return nil, err
		}
		s.Revision = revision
		sessions = append(sessions, s)
	}
	return sessions, rows.Err()
}
