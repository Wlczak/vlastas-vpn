package main

import (
	"github.com/Wlczak/vlastas-vpn/routing"
	"github.com/Wlczak/vlastas-vpn/storage"
	"path/filepath"
	"testing"
)

func TestListenerIdentitySurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	s, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	key, err := initialize(s, "", 51821)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s, err = storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()
	again, err := initialize(s, "", 51821)
	if err != nil || again != key {
		t.Fatal("identity changed")
	}
	other, _ := routing.GenerateKey()
	if _, err = initialize(s, other, 51821); err == nil {
		t.Fatal("silently rotated existing identity")
	}
}
