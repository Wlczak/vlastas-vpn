package metrics

import "time"

// Resource is non-secret reporting metadata, independent of live configuration.
type Resource struct {
	Kind    string
	ID      string
	Name    string
	Removed bool
}

func (r *Recorder) Resources(now time.Time) ([]Resource, error) {
	rows, err := r.db.Query(`SELECT kind,id,name,archived_at>0 FROM resource_history WHERE archived_at=0 OR archived_at>=? ORDER BY kind,name,id`, now.Add(-RetentionDays*24*time.Hour).Unix())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Resource{}
	for rows.Next() {
		var v Resource
		if err = rows.Scan(&v.Kind, &v.ID, &v.Name, &v.Removed); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (r *Recorder) Totals(now time.Time) (upload, download uint64, err error) {
	err = r.db.QueryRow("SELECT COALESCE(SUM(upload),0),COALESCE(SUM(download),0) FROM usage_buckets WHERE bucket>=? AND bucket<=?", now.Add(-30*24*time.Hour).Unix(), now.Unix()).Scan(&upload, &download)
	return
}

// SummaryFor groups packet-time identities before joining display metadata.
// This keeps memory proportional to report rows rather than retained buckets.
func (r *Recorder) SummaryFor(now time.Time, user, group, device string, days int) ([]Series, error) {
	if days < 1 || days > RetentionDays {
		days = 30
	}
	query := `SELECT 0,b.user_id,b.group_id,b.device_id,COALESCE(d.name,b.device_id),COALESCE(d.archived_at,1)>0,COALESCE(a.username,b.user_id),COALESCE(g.name,b.group_id),b.upload,b.download FROM (SELECT user_id,group_id,device_id,SUM(upload) upload,SUM(download) download FROM usage_buckets WHERE bucket>=? AND bucket<=?`
	args := []any{now.Add(-time.Duration(days) * 24 * time.Hour).Unix(), now.Unix()}
	if user != "" {
		query += " AND user_id=?"
		args = append(args, user)
	}
	if group != "" {
		query += " AND group_id=?"
		args = append(args, group)
	}
	if device != "" {
		query += " AND device_id=?"
		args = append(args, device)
	}
	query += ` GROUP BY user_id,group_id,device_id) b LEFT JOIN resource_history d ON d.kind='device' AND d.id=b.device_id LEFT JOIN resource_history g ON g.kind='group' AND g.id=b.group_id LEFT JOIN accounts a ON a.id=b.user_id ORDER BY b.device_id,b.user_id,b.group_id`
	rows, err := r.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	return readSeries(rows)
}
