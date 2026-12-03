package routing

import "time"

// Usage is routed IPv4 bytes, excluding WireGuard overhead. The account and
// connection are captured when routing, not inferred at a later sampling time.
type Usage struct {
	Bucket   int64  `json:"bucket"`
	DeviceID string `json:"device_id"`
	UserID   string `json:"user_id"`
	GroupID  string `json:"group_id"`
	Upload   uint64 `json:"upload"`
	Download uint64 `json:"download"`
}
type usageKey struct {
	bucket              int64
	device, user, group string
}

func (d *Dispatcher) recordUsage(device, user, group string, upload, download uint64) {
	key := usageKey{d.now().Truncate(5 * time.Minute).Unix(), device, user, group}
	v := d.usage[key]
	v.Bucket = key.bucket
	v.DeviceID = device
	v.UserID = user
	v.GroupID = group
	v.Upload += upload
	v.Download += download
	d.usage[key] = v
}
func (d *Dispatcher) TakeUsage() []Usage {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]Usage, 0, len(d.usage))
	for _, v := range d.usage {
		out = append(out, v)
	}
	d.usage = map[usageKey]Usage{}
	return out
}
