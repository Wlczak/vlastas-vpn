package storage

import (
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
