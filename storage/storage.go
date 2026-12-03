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
	ID           string `json:"id"`
	Name         string `json:"name"`
	CredentialID string `json:"credential_id"`
	Location     string `json:"location"`
	Enabled      bool   `json:"enabled"`
}
type Device struct {
	ID        string `json:"id"`
	PublicKey string `json:"public_key"`
	Address   string `json:"address"`
	GroupID   string `json:"group_id"`
}
type Operation struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	GroupID   string    `json:"group_id,omitempty"`
	DeviceID  string    `json:"device_id,omitempty"`
	Phase     string    `json:"phase"`
	Error     string    `json:"error,omitempty"`
	Target    string    `json:"target,omitempty"`
	Deadline  time.Time `json:"deadline,omitzero"`
	Remaining int       `json:"remaining_flows"`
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
	if version > 1 {
		return fmt.Errorf("unsupported database version %d", version)
	}
	_, err := s.db.Exec(`
 CREATE TABLE IF NOT EXISTS credentials(id TEXT PRIMARY KEY, secret TEXT NOT NULL, payload TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS groups_config(id TEXT PRIMARY KEY, credential_id TEXT NOT NULL UNIQUE REFERENCES credentials(id), payload TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, public_key TEXT NOT NULL UNIQUE, address TEXT NOT NULL UNIQUE, group_id TEXT NOT NULL REFERENCES groups_config(id), payload TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS operations(id TEXT PRIMARY KEY, payload TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
 PRAGMA user_version=1;`)
	return err
}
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
	for _, c := range v.Credentials {
		if _, err = tx.Exec("INSERT INTO credentials VALUES(?,?,?)", c.ID, c.PrivateKey, encode(c)); err != nil {
			return err
		}
	}
	for _, g := range v.Groups {
		if _, err = tx.Exec("INSERT INTO groups_config VALUES(?,?,?)", g.ID, g.CredentialID, encode(g)); err != nil {
			return err
		}
	}
	for _, d := range v.Devices {
		if _, err = tx.Exec("INSERT INTO devices VALUES(?,?,?,?,?)", d.ID, d.PublicKey, d.Address, d.GroupID, encode(d)); err != nil {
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
	return tx.Commit()
}
