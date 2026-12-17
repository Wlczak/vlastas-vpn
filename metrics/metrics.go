// Package metrics batches routed byte deltas independently from configuration.
package metrics

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"github.com/Wlczak/vlastas-vpn/routing"
	"strconv"
	"sync"
	"time"
)

type Live struct {
	UploadPerSecond   float64 `json:"upload_per_second"`
	DownloadPerSecond float64 `json:"download_per_second"`
}

const RetentionDays = 365

type Series struct {
	DeviceID   string `json:"device_id"`
	DeviceName string `json:"device_name"`
	Removed    bool   `json:"removed"`
	Username   string `json:"username"`
	GroupName  string `json:"group_name"`
	Bucket     int64  `json:"bucket"`
	UserID     string `json:"user_id"`
	GroupID    string `json:"group_id"`
	Upload     uint64 `json:"upload"`
	Download   uint64 `json:"download"`
}
type pair struct{ user, group, device string }
type Recorder struct {
	pendingSessions, inflightSessions []routing.Session
	byPair                            map[pair]Live
	inflight                          []routing.Usage
	mu                                sync.Mutex
	db                                *sql.DB
	pending                           []routing.Usage
	batch                             string
	batchAt                           time.Time
	last                              time.Time
	live                              Live
}

func New(db *sql.DB) *Recorder { return &Recorder{db: db} }
func (r *Recorder) Observe(samples []routing.Usage, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	pairs := map[pair]Live{}
	var up, down uint64
	for _, s := range samples {
		up += s.Upload
		down += s.Download
		key := pair{s.UserID, s.GroupID, s.DeviceID}
		value := pairs[key]
		value.UploadPerSecond += float64(s.Upload)
		value.DownloadPerSecond += float64(s.Download)
		pairs[key] = value
	}
	if !r.last.IsZero() {
		seconds := now.Sub(r.last).Seconds()
		if seconds > 0 {
			r.live = Live{float64(up) / seconds, float64(down) / seconds}
			for key, value := range pairs {
				value.UploadPerSecond /= seconds
				value.DownloadPerSecond /= seconds
				pairs[key] = value
			}
			r.byPair = pairs
		}
	}
	r.last = now
	r.pending = append(r.pending, samples...)
}
func (r *Recorder) Live() Live { r.mu.Lock(); defer r.mu.Unlock(); return r.live }
func (r *Recorder) Flush(now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.batch == "" {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return err
		}
		r.batch = hex.EncodeToString(b[:])
		r.batchAt = now
		r.inflight = r.pending
		r.pending = nil
		r.inflightSessions, r.pendingSessions = r.pendingSessions, nil
	}
	tx, err := r.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.Exec("INSERT OR IGNORE INTO usage_checkpoints VALUES(?,?,0,0)", strconv.FormatInt(r.batchAt.Unix(), 10), r.batch)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 0 {
		if err := saveSessions(tx, r.inflightSessions); err != nil {
			return err
		}
		for _, s := range r.inflight {
			if _, err = tx.Exec(`INSERT INTO usage_buckets VALUES(?,?,?,?,?,?) ON CONFLICT(bucket,device_id,user_id,group_id) DO UPDATE SET upload=upload+excluded.upload,download=download+excluded.download`, s.Bucket, s.DeviceID, s.UserID, s.GroupID, s.Upload, s.Download); err != nil {
				return err
			}
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	r.inflight = nil
	r.inflightSessions = nil
	r.batch = ""
	return nil
}
func (r *Recorder) History(now time.Time, user, group string) ([]Series, error) {
	return r.HistoryFor(now, user, group, "", 30)
}
func (r *Recorder) HistoryFor(now time.Time, user, group, device string, days int) ([]Series, error) {
	query := `SELECT b.bucket,b.user_id,b.group_id,b.device_id,COALESCE(d.name,b.device_id),COALESCE(d.archived_at,1)>0,COALESCE(a.username,b.user_id),COALESCE(g.name,b.group_id),SUM(b.upload),SUM(b.download) FROM usage_buckets b LEFT JOIN resource_history d ON d.kind='device' AND d.id=b.device_id LEFT JOIN resource_history g ON g.kind='group' AND g.id=b.group_id LEFT JOIN accounts a ON a.id=b.user_id WHERE b.bucket>=? AND b.bucket<=?`
	if days < 1 || days > RetentionDays {
		days = 30
	}
	args := []any{now.Add(-time.Duration(days) * 24 * time.Hour).Unix(), now.Unix()}
	if user != "" {
		query += " AND b.user_id=?"
		args = append(args, user)
	}
	if group != "" {
		query += " AND b.group_id=?"
		args = append(args, group)
	}
	if device != "" {
		query += " AND b.device_id=?"
		args = append(args, device)
	}
	query += " GROUP BY b.bucket,b.user_id,b.group_id,b.device_id ORDER BY b.bucket,b.user_id,b.group_id,b.device_id"
	rows, err := r.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	return readSeries(rows)
}

func readSeries(rows *sql.Rows) ([]Series, error) {
	defer func() { _ = rows.Close() }()
	out := []Series{}
	for rows.Next() {
		var s Series
		if err := rows.Scan(&s.Bucket, &s.UserID, &s.GroupID, &s.DeviceID, &s.DeviceName, &s.Removed, &s.Username, &s.GroupName, &s.Upload, &s.Download); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (r *Recorder) LiveFor(user, group string) Live { return r.LiveForDevice(user, group, "") }
func (r *Recorder) LiveForDevice(user, group, device string) Live {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := Live{}
	for key, value := range r.byPair {
		if (user == "" || key.user == user) && (group == "" || key.group == group) && (device == "" || key.device == device) {
			out.UploadPerSecond += value.UploadPerSecond
			out.DownloadPerSecond += value.DownloadPerSecond
		}
	}
	return out
}
