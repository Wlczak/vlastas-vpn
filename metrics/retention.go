package metrics

import (
	"database/sql"
	"time"
)

func (r *Recorder) CleanupDue(now time.Time) (bool, error) {
	var last int64
	err := r.db.QueryRow("SELECT value FROM maintenance WHERE key='history_cleanup'").Scan(&last)
	if err == sql.ErrNoRows {
		return true, nil
	}
	return now.Unix()-last >= 7*24*60*60, err
}

// Prune runs independently of flushing; the persisted schedule survives restart.
func (r *Recorder) Prune(now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	due, err := r.CleanupDue(now)
	if err != nil || !due {
		return err
	}
	tx, err := r.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	cutoff := now.Add(-RetentionDays * 24 * time.Hour).Unix()
	if _, err = tx.Exec("DELETE FROM device_sessions WHERE ended<?", time.Unix(cutoff, 0).UnixNano()); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM usage_buckets WHERE bucket<?", cutoff); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM usage_checkpoints WHERE CAST(epoch AS INTEGER)<? AND counter<>?", cutoff, r.batch); err != nil {
		return err
	}
	if _, err = tx.Exec(`DELETE FROM resource_history WHERE archived_at>0 AND archived_at<? AND NOT EXISTS (SELECT 1 FROM usage_buckets b WHERE (resource_history.kind='device' AND b.device_id=resource_history.id) OR (resource_history.kind='group' AND b.group_id=resource_history.id))`, cutoff); err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO maintenance VALUES('history_cleanup',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", now.Unix()); err != nil {
		return err
	}
	return tx.Commit()
}
