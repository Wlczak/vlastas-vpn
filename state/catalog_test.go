package state

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCatalogKeepsLastGoodResult(t *testing.T) {
	fail := false
	b := make([]byte, 32)
	b[0] = 1
	key := base64.StdEncoding.EncodeToString(b)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail {
			w.WriteHeader(503)
			return
		}
		_ = json.NewEncoder(w).Encode([]MullvadServerLocation{{Hostname: "br", Active: true, Type: "wireguard", IPv4AddrIn: "192.0.2.1", Pubkey: key}, {Hostname: "off", Type: "wireguard", IPv4AddrIn: "192.0.2.2", Pubkey: key}})
	}))
	defer server.Close()
	c := NewCatalog(server.Client(), server.URL)
	if _, err := c.Resolve("br"); err == nil {
		t.Fatal("resolved before fetch")
	}
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(c.View().Locations) != 1 {
		t.Fatal("filter")
	}
	fail = true
	if c.Refresh(context.Background()) == nil {
		t.Fatal("accepted status")
	}
	if _, err := c.Resolve("br"); err != nil {
		t.Fatal("lost cache")
	}
	if !c.View().Stale {
		t.Fatal("missing stale status")
	}
}
func TestCatalogMalformedAndTimeout(t *testing.T) {
	for _, body := range []string{"broken", "[]"} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) }))
		c := NewCatalog(s.Client(), s.URL)
		if c.Refresh(context.Background()) == nil {
			t.Fatal("accepted empty or malformed response")
		}
		s.Close()
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer s.Close()
	c := NewCatalog(&http.Client{Timeout: 10 * time.Millisecond}, s.URL)
	if c.Refresh(context.Background()) == nil {
		t.Fatal("missing timeout")
	}
}
