// Package storage holds desired configuration and durable operation history.
// A single manager serializes writes; snapshots are committed atomically.
package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

type Credential struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	PrivateKey string `json:"-"`
	Address    string `json:"address"`
	Port       uint16 `json:"port"`
}
type Group struct {
	Automatic     bool      `json:"automatic,omitempty"`
	OwnerID       string    `json:"owner_id"`
	OwnedSince    time.Time `json:"owned_since"`
	OwnerActivity time.Time `json:"owner_activity"`
	LastActivity  time.Time `json:"last_activity"`
	CreatedAt     time.Time `json:"created_at"`
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	CredentialID  string    `json:"credential_id"`
	Location      string    `json:"location"`
	Enabled       bool      `json:"enabled"`
}
type LocationPreference struct {
	Country  string `json:"country,omitempty"`
	Hostname string `json:"hostname,omitempty"`
}
type Device struct {
	LastSeen           time.Time          `json:"last_seen,omitzero"`
	OwnerID            string             `json:"owner_id"`
	Name               string             `json:"name"`
	ID                 string             `json:"id"`
	PublicKey          string             `json:"public_key"`
	Address            string             `json:"address"`
	GroupID            string             `json:"group_id"`
	LocationPreference LocationPreference `json:"location_preference"`
	AutoConnectPaused  bool               `json:"auto_connect_paused,omitempty"`
}
type Operation struct {
	ResourceName string    `json:"resource_name,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	FinishedAt   time.Time `json:"finished_at,omitzero"`
	ActorID      string    `json:"actor_id,omitempty"`
	ID           string    `json:"id"`
	Kind         string    `json:"kind"`
	GroupID      string    `json:"group_id,omitempty"`
	DeviceID     string    `json:"device_id,omitempty"`
	Phase        string    `json:"phase"`
	Error        string    `json:"error,omitempty"`
	Target       string    `json:"target,omitempty"`
	Deadline     time.Time `json:"deadline,omitzero"`
	Remaining    int       `json:"remaining_flows"`
}
type Snapshot struct {
	Credentials []Credential
	Groups      []Group
	Devices     []Device
	Operations  []Operation
	Settings    map[string]string
}
type Store struct{ db *sql.DB }

func Open(path string) (*Store, error) {
	if path != ":memory:" {
		dir := filepath.Dir(path)
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			return nil, err
		}
		if err = f.Chmod(0600); err != nil {
			_ = f.Close()
			return nil, err
		}
		_ = f.Close()
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err = s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}
func (s *Store) Close() error { return s.db.Close() }
func (s *Store) migrate() error {
	if _, err := s.db.Exec("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;"); err != nil {
		return err
	}
	var version int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version > 4 {
		return fmt.Errorf("unsupported database version %d", version)
	}
	_, err := s.db.Exec(`
 CREATE TABLE IF NOT EXISTS credentials(id TEXT PRIMARY KEY, secret TEXT NOT NULL, payload TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS groups_config(id TEXT PRIMARY KEY, credential_id TEXT NOT NULL UNIQUE REFERENCES credentials(id), payload TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, public_key TEXT NOT NULL UNIQUE, address TEXT NOT NULL UNIQUE, group_id TEXT NOT NULL REFERENCES groups_config(id), payload TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS operations(id TEXT PRIMARY KEY, payload TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
`)
	if err != nil {
		return err
	}
	if version < 2 {
		tx, e := s.db.Begin()
		if e != nil {
			return e
		}
		defer func() { _ = tx.Rollback() }()
		_, e = tx.Exec(`ALTER TABLE devices RENAME TO devices_v1;
 CREATE TABLE devices(id TEXT PRIMARY KEY, public_key TEXT NOT NULL UNIQUE, address TEXT NOT NULL UNIQUE, group_id TEXT REFERENCES groups_config(id), payload TEXT NOT NULL);
 INSERT INTO devices SELECT id,public_key,address,group_id,payload FROM devices_v1;
 DROP TABLE devices_v1;
 CREATE TABLE accounts(id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, password TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','user')), enabled INTEGER NOT NULL, version INTEGER NOT NULL DEFAULT 1);
 CREATE TABLE invitations(hash TEXT PRIMARY KEY, role TEXT NOT NULL, expires INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0, reset_user TEXT NOT NULL DEFAULT '');
 CREATE TABLE auth_tokens(id TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE, user_id TEXT NOT NULL REFERENCES accounts(id), kind TEXT NOT NULL, name TEXT NOT NULL, expires INTEGER NOT NULL, idle_until INTEGER NOT NULL, version INTEGER NOT NULL, csrf TEXT NOT NULL);
 CREATE TABLE usage_buckets(bucket INTEGER NOT NULL, device_id TEXT NOT NULL, user_id TEXT NOT NULL, group_id TEXT NOT NULL, upload INTEGER NOT NULL, download INTEGER NOT NULL, PRIMARY KEY(bucket,device_id,user_id,group_id));
 CREATE TABLE usage_checkpoints(epoch TEXT NOT NULL, counter TEXT NOT NULL, upload INTEGER NOT NULL, download INTEGER NOT NULL, PRIMARY KEY(epoch,counter));
 PRAGMA user_version=2;`)
		if e != nil {
			return e
		}
		if e = tx.Commit(); e != nil {
			return e
		}
	}
	if version < 3 {
		tx, e := s.db.Begin()
		if e != nil {
			return e
		}
		defer func() { _ = tx.Rollback() }()
		_, e = tx.Exec(`CREATE TABLE resource_history(kind TEXT NOT NULL,id TEXT NOT NULL,name TEXT NOT NULL,owner_id TEXT NOT NULL,details TEXT NOT NULL,archived_at INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(kind,id));
 CREATE INDEX resource_history_expiry ON resource_history(archived_at);
 CREATE INDEX usage_expiry ON usage_buckets(bucket);
 CREATE TABLE maintenance(key TEXT PRIMARY KEY,value INTEGER NOT NULL);
 INSERT INTO resource_history(kind,id,name,owner_id,details) SELECT 'device',id,COALESCE(json_extract(payload,'$.name'),id),COALESCE(json_extract(payload,'$.owner_id'),''),json_object('address',address) FROM devices;
 INSERT INTO resource_history(kind,id,name,owner_id,details) SELECT 'group',id,COALESCE(json_extract(payload,'$.name'),id),COALESCE(json_extract(payload,'$.owner_id'),''),json_object('location',json_extract(payload,'$.location')) FROM groups_config;
 PRAGMA user_version=3;`)
		if e != nil {
			return e
		}
		if e = tx.Commit(); e != nil {
			return e
		}
	}
	if version < 4 {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		_, err = tx.Exec(`CREATE TABLE device_sessions (
 id TEXT PRIMARY KEY, device_id TEXT NOT NULL, user_id TEXT NOT NULL, group_id TEXT NOT NULL,
 started INTEGER NOT NULL, ended INTEGER, revision INTEGER NOT NULL, details BLOB NOT NULL
);
CREATE INDEX device_sessions_history ON device_sessions(device_id, started);
CREATE INDEX device_sessions_expiry ON device_sessions(ended);
PRAGMA user_version=4;`)
		if err != nil {
			return err
		}
		return tx.Commit()
	}
	return nil
}

// Database is for independent transactional auth and usage repositories. Those
// tables are deliberately excluded from configuration snapshot replacement.
func (s *Store) Database() *sql.DB { return s.db }
func (s *Store) Load() (Snapshot, error) {
	out := Snapshot{Settings: map[string]string{}}
	for _, table := range []string{"credentials", "groups_config", "devices", "operations"} {
		query := "SELECT payload FROM " + table + " ORDER BY id"
		if table == "credentials" {
			query = "SELECT payload,secret FROM credentials ORDER BY id"
		}
		rows, err := s.db.Query(query)
		if err != nil {
			return out, err
		}
		for rows.Next() {
			var raw, secret string
			if table == "credentials" {
				err = rows.Scan(&raw, &secret)
			} else {
				err = rows.Scan(&raw)
			}
			if err != nil {
				_ = rows.Close()
				return out, err
			}
			switch table {
			case "credentials":
				var v Credential
				err = json.Unmarshal([]byte(raw), &v)
				v.PrivateKey = secret
				out.Credentials = append(out.Credentials, v)
			case "groups_config":
				var v Group
				err = json.Unmarshal([]byte(raw), &v)
				out.Groups = append(out.Groups, v)
			case "devices":
				var v Device
				err = json.Unmarshal([]byte(raw), &v)
				out.Devices = append(out.Devices, v)
			case "operations":
				var v Operation
				err = json.Unmarshal([]byte(raw), &v)
				out.Operations = append(out.Operations, v)
			}
			if err != nil {
				_ = rows.Close()
				return out, err
			}
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return out, err
		}
	}
	rows, err := s.db.Query("SELECT key,value FROM settings")
	if err != nil {
		return out, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return out, err
		}
		out.Settings[k] = v
	}
	return out, rows.Err()
}
func (s *Store) Save(v Snapshot) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, table := range []string{"devices", "groups_config", "credentials", "operations", "settings"} {
		if _, err = tx.Exec("DELETE FROM " + table); err != nil {
			return err
		}
	}
	encode := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	history := func(kind, id, name, owner string, details any) error {
		_, e := tx.Exec(`INSERT INTO resource_history(kind,id,name,owner_id,details,archived_at) VALUES(?,?,?,?,?,0) ON CONFLICT(kind,id) DO UPDATE SET name=excluded.name,owner_id=excluded.owner_id,details=excluded.details,archived_at=0`, kind, id, name, owner, encode(details))
		return e
	}
	for _, c := range v.Credentials {
		if _, err = tx.Exec("INSERT INTO credentials VALUES(?,?,?)", c.ID, c.PrivateKey, encode(c)); err != nil {
			return err
		}
	}
	for _, g := range v.Groups {
		if err = history("group", g.ID, g.Name, g.OwnerID, map[string]string{"location": g.Location}); err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO groups_config VALUES(?,?,?)", g.ID, g.CredentialID, encode(g)); err != nil {
			return err
		}
	}
	for _, d := range v.Devices {
		if err = history("device", d.ID, d.Name, d.OwnerID, map[string]string{"address": d.Address}); err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO devices VALUES(?,?,?,?,?)", d.ID, d.PublicKey, d.Address, nullable(d.GroupID), encode(d)); err != nil {
			return err
		}
	}
	for _, o := range v.Operations {
		if _, err = tx.Exec("INSERT INTO operations VALUES(?,?)", o.ID, encode(o)); err != nil {
			return err
		}
	}
	for k, val := range v.Settings {
		if _, err = tx.Exec("INSERT INTO settings VALUES(?,?)", k, val); err != nil {
			return err
		}
	}
	for kind, table := range map[string]string{"device": "devices", "group": "groups_config"} {
		if _, err = tx.Exec("UPDATE resource_history SET archived_at=? WHERE kind=? AND archived_at=0 AND id NOT IN (SELECT id FROM "+table+")", time.Now().Unix(), kind); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func nullable(v string) any {
	if v == "" {
		return nil
	}
	return v
}
