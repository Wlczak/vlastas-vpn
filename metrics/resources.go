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
