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
type Series struct {
	Bucket   int64  `json:"bucket"`
	UserID   string `json:"user_id"`
	GroupID  string `json:"group_id"`
	Upload   uint64 `json:"upload"`
	Download uint64 `json:"download"`
}
type pair struct{ user, group string }
type Recorder struct {
	byPair   map[pair]Live
	inflight []routing.Usage
	mu       sync.Mutex
	db       *sql.DB
	pending  []routing.Usage
	batch    string
	batchAt  time.Time
	last     time.Time
	live     Live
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
		key := pair{s.UserID, s.GroupID}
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
		for _, s := range r.inflight {
			if _, err = tx.Exec(`INSERT INTO usage_buckets VALUES(?,?,?,?,?,?) ON CONFLICT(bucket,device_id,user_id,group_id) DO UPDATE SET upload=upload+excluded.upload,download=download+excluded.download`, s.Bucket, s.DeviceID, s.UserID, s.GroupID, s.Upload, s.Download); err != nil {
				return err
			}
		}
	}
	cutoff := now.Add(-30 * 24 * time.Hour).Unix()
	if _, err = tx.Exec("DELETE FROM usage_buckets WHERE bucket<?", cutoff); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM usage_checkpoints WHERE CAST(epoch AS INTEGER)<?", cutoff); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	r.inflight = nil
	r.batch = ""
	return nil
}
func (r *Recorder) History(now time.Time, user, group string) ([]Series, error) {
	query := "SELECT bucket,user_id,group_id,SUM(upload),SUM(download) FROM usage_buckets WHERE bucket>=?"
	args := []any{now.Add(-30 * 24 * time.Hour).Unix()}
	if user != "" {
		query += " AND user_id=?"
		args = append(args, user)
	}
	if group != "" {
		query += " AND group_id=?"
		args = append(args, group)
	}
	query += " GROUP BY bucket,user_id,group_id ORDER BY bucket,user_id,group_id"
	rows, err := r.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Series{}
	for rows.Next() {
		var s Series
		if err = rows.Scan(&s.Bucket, &s.UserID, &s.GroupID, &s.Upload, &s.Download); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (r *Recorder) LiveFor(user, group string) Live {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := Live{}
	for key, value := range r.byPair {
		if (user == "" || key.user == user) && (group == "" || key.group == group) {
			out.UploadPerSecond += value.UploadPerSecond
			out.DownloadPerSecond += value.DownloadPerSecond
		}
	}
	return out
}
