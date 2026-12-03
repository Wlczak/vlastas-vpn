package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/Wlczak/vlastas-vpn/auth"
	"github.com/Wlczak/vlastas-vpn/control"
	"github.com/Wlczak/vlastas-vpn/routing"
	"github.com/Wlczak/vlastas-vpn/state"
	"github.com/Wlczak/vlastas-vpn/storage"
	"github.com/Wlczak/vlastas-vpn/vpn"
	"github.com/gin-gonic/gin"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

type testCatalog struct{}

func (testCatalog) Resolve(h string) (state.MullvadServerLocation, error) {
	if h != "br" && h != "au" {
		return state.MullvadServerLocation{}, fmt.Errorf("missing")
	}
	return state.MullvadServerLocation{Hostname: h, IPv4AddrIn: "192.0.2.1", Pubkey: testKey(9)}, nil
}
func (testCatalog) View() state.CatalogView { return state.CatalogView{FetchedAt: time.Now()} }

type testPeers struct{}

func (testPeers) AddPeer(string, string) error { return nil }
func (testPeers) RemovePeer(string) error      { return nil }

type testGateway struct{}

func (testGateway) Send([]byte) error { return nil }
func (testGateway) Close()            {}
func testKey(v byte) string {
	b := make([]byte, 32)
	b[0] = v
	return base64.StdEncoding.EncodeToString(b)
}
func TestManagementAPI(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()
	accounts, token := seedAuth(t, db)
	_ = token
	d := routing.New()
	defer func() { _ = d.Close() }()
	m, err := control.New(db, testCatalog{}, d, testPeers{}, func(vpn.VpnConfig, func([]byte)) (vpn.PacketGateway, error) { return testGateway{}, nil }, accounts)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	r := gin.New()
	SetupApiRouter(r.Group("/api/v1"), m, accounts)
	request := func(method, path, raw string, want int) map[string]any {
		t.Helper()
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, "/api/v1"+path, strings.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		r.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), testKey(1)) {
			t.Fatal("private key exposed")
		}
		out := map[string]any{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	request("POST", "/credentials", "{", 400)
	request("POST", "/credentials", `{"unexpected":1}`, 400)
	c := request("POST", "/credentials", fmt.Sprintf(`{"name":"up","private_key":%q,"address":"10.64.0.2"}`, testKey(1)), 201)
	g := request("POST", "/groups", fmt.Sprintf(`{"name":"Brazil","credential_id":%q,"hostname":"br"}`, c["id"]), 202)
	gid := g["group"].(map[string]any)["id"].(string)
	request("POST", "/groups", fmt.Sprintf(`{"name":"duplicate","credential_id":%q,"hostname":"br"}`, c["id"]), 409)
	m.Tick()
	dev := request("POST", "/devices", fmt.Sprintf(`{"public_key":%q,"group_id":%q}`, testKey(2), gid), 201)
	if dev["address"] != "10.1.0.2" {
		t.Fatal("address allocation")
	}
	request("DELETE", "/groups/"+gid, "", 409)
	request("POST", "/devices", fmt.Sprintf(`{"public_key":%q,"group_id":%q}`, testKey(2), gid), 409)
	op := request("POST", "/groups/"+gid+"/location", `{"hostname":"au"}`, 202)
	request("GET", "/operations/"+op["id"].(string), "", 200)
	request("POST", "/groups/"+gid+"/stop", "", 409)
	m.Tick()
	m.Tick()
	m.Tick()
	status := request("GET", "/groups/"+gid, "", 200)
	if status["applied_location"] != "au" {
		t.Fatal("location not applied")
	}
	request("POST", "/setLocation", `{"LocationHostname":"br"}`, 202)
	m.Tick()
	m.Tick()
	m.Tick()
	request("GET", "/getCurrentLocation", "", 200)
	request("DELETE", "/credentials/"+c["id"].(string), "", 409)
	request("DELETE", "/devices/"+dev["id"].(string), "", 204)
	request("DELETE", "/groups/"+gid, "", 202)
	m.Tick()
	m.Tick()
	request("DELETE", "/credentials/"+c["id"].(string), "", 204)
	request("GET", "/groups/missing", "", 404)
	request("GET", "/getCurrentLocation", "", 400)
}

func TestOpenAPICoversEveryRoute(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()
	accounts, token := seedAuth(t, db)
	_ = token
	d := routing.New()
	defer func() { _ = d.Close() }()
	m, err := control.New(db, testCatalog{}, d, testPeers{}, func(vpn.VpnConfig, func([]byte)) (vpn.PacketGateway, error) { return testGateway{}, nil }, accounts)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	r := gin.New()
	SetupApiRouter(r.Group("/api/v1"), m, accounts)
	raw, err := os.ReadFile("../docs/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]any `json:"paths"`
	}
	if err = json.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, methods := range spec.Paths {
		count += len(methods)
	}
	if count != len(r.Routes()) {
		t.Fatal("spec and route count differ")
	}
	for _, route := range r.Routes() {
		path := strings.TrimPrefix(route.Path, "/api/v1")
		path = strings.ReplaceAll(path, ":id", "{id}")
		if spec.Paths[path][strings.ToLower(route.Method)] == nil {
			t.Errorf("undocumented %s %s", route.Method, path)
		}
	}
}

func seedAuth(t *testing.T, db *storage.Store) (*auth.Service, string) {
	t.Helper()
	s := auth.New(db.Database())
	invite, err := s.Bootstrap()
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Redeem(invite.Token, "admin", "a long password")
	if err != nil {
		t.Fatal(err)
	}
	token, err := s.IssueToken(a.ID, "test")
	if err != nil {
		t.Fatal(err)
	}
	return s, token.Token
}
