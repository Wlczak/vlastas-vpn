package storage

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPersistenceAndAtomicConstraints(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	v := Snapshot{Credentials: []Credential{{ID: "c", PrivateKey: "secret"}}, Groups: []Group{{ID: "g", CredentialID: "c"}}, Devices: []Device{{ID: "d", GroupID: "g", Address: "10.1.0.2", PublicKey: "key"}}, Settings: map[string]string{"key": "value"}}
	if err = s.Save(v); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()
	got, err := s.Load()
	if err != nil || got.Credentials[0].PrivateKey != "secret" {
		t.Fatalf("restore: %+v %v", got, err)
	}
	b, _ := json.Marshal(got.Credentials)
	if strings.Contains(string(b), "secret") {
		t.Fatal("secret exposed")
	}
	v.Devices = append(v.Devices, Device{ID: "bad", GroupID: "g", Address: "10.1.0.2", PublicKey: "other"})
	if s.Save(v) == nil {
		t.Fatal("duplicate accepted")
	}
	got, err = s.Load()
	if err != nil || len(got.Devices) != 1 {
		t.Fatal("failed save changed persisted state")
	}
	v.Devices = nil
	v.Groups = append(v.Groups, Group{ID: "g2", CredentialID: "c"})
	if s.Save(v) == nil {
		t.Fatal("shared credential accepted")
	}
	v.Groups = []Group{{ID: "g", CredentialID: "absent"}}
	if s.Save(v) == nil {
		t.Fatal("broken reference accepted")
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatal("unsafe permissions")
	}
}

func TestUnassignedDeviceAndIndependentTables(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	_, err = s.Database().Exec("INSERT INTO accounts VALUES('u','user','hash','user',1,1)")
	if err != nil {
		t.Fatal(err)
	}
	v := Snapshot{Devices: []Device{{ID: "d", OwnerID: "u", Name: "Laptop", PublicKey: "key", Address: "10.1.0.2"}}}
	if err = s.Save(v); err != nil {
		t.Fatal(err)
	}
	if err = s.Save(v); err != nil {
		t.Fatal(err)
	}
	var n int
	if err = s.Database().QueryRow("SELECT count(*) FROM accounts").Scan(&n); err != nil || n != 1 {
		t.Fatal("snapshot erased account")
	}
	got, err := s.Load()
	if err != nil || got.Devices[0].GroupID != "" || got.Devices[0].OwnerID != "u" {
		t.Fatal("unassigned ownership did not persist")
	}
}

func TestVersionOneMigrationPreservesConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE credentials(id TEXT PRIMARY KEY,secret TEXT NOT NULL,payload TEXT NOT NULL); CREATE TABLE groups_config(id TEXT PRIMARY KEY,credential_id TEXT NOT NULL UNIQUE REFERENCES credentials(id),payload TEXT NOT NULL); CREATE TABLE devices(id TEXT PRIMARY KEY,public_key TEXT NOT NULL UNIQUE,address TEXT NOT NULL UNIQUE,group_id TEXT NOT NULL REFERENCES groups_config(id),payload TEXT NOT NULL); PRAGMA user_version=1; INSERT INTO credentials VALUES('c','private','{"id":"c","name":"key"}'); INSERT INTO groups_config VALUES('g','c','{"id":"g","credential_id":"c","location":"br","enabled":true}'); INSERT INTO devices VALUES('d','public','10.1.0.2','g','{"id":"d","public_key":"public","address":"10.1.0.2","group_id":"g"}');`)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	v, err := s.Load()
	if err != nil || v.Credentials[0].PrivateKey != "private" || v.Devices[0].Address != "10.1.0.2" {
		t.Fatal("migration lost config")
	}
	v.Devices[0].GroupID = ""
	if err = s.Save(v); err != nil {
		t.Fatal("migration did not permit unassigned devices", err)
	}
	var version int
	if err = s.Database().QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != 2 {
		t.Fatal("schema version")
	}
}
