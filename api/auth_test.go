package api

import (
	"encoding/json"
	"fmt"
	"github.com/Wlczak/vlastas-vpn/control"
	"github.com/Wlczak/vlastas-vpn/routing"
	"github.com/Wlczak/vlastas-vpn/storage"
	"github.com/Wlczak/vlastas-vpn/vpn"
	"github.com/gin-gonic/gin"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCookieCSRFAndBearerSeparation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	accounts, _ := seedAuth(t, db)
	d := routing.New()
	defer func() { _ = d.Close() }()
	m, err := control.New(db, testCatalog{}, d, testPeers{}, func(vpn.VpnConfig, func([]byte)) (vpn.PacketGateway, error) { return testGateway{}, nil }, accounts)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	r := gin.New()
	SetupApiRouter(r.Group("/api/v1"), m, accounts)
	request := func(method, path, raw, origin, csrf, bearer string, cookie *http.Cookie, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "https://vpn.test/api/v1"+path, strings.NewReader(raw))
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
		}
		return w
	}
	request("POST", "/auth/login", `{"username":"admin","password":"a long password"}`, "https://evil.test", "", "", nil, 403)
	w := request("POST", "/auth/login", `{"username":"admin","password":"a long password"}`, "https://vpn.test", "", "", nil, 200)
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatal("unsafe cookie")
	}
	cookie := cookies[0]
	var login struct {
		CSRF string `json:"csrf_token"`
	}
	if err = json.Unmarshal(w.Body.Bytes(), &login); err != nil || login.CSRF == "" {
		t.Fatal("missing CSRF")
	}
	request("GET", "/auth/me", "", "", "", "", cookie, 200)
	request("POST", "/auth/tokens", `{"name":"script"}`, "https://vpn.test", "", "", cookie, 403)
	request("POST", "/auth/tokens", `{"name":"script"}`, "https://evil.test", login.CSRF, "", cookie, 403)
	w = request("POST", "/auth/tokens", `{"name":"script"}`, "https://vpn.test", login.CSRF, "", cookie, 201)
	var token struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &token)
	request("GET", "/server", "", "", "", cookie.Value, nil, 401)
	request("GET", "/admin/settings", "", "", "", token.Token, nil, 200)
	request("POST", "/auth/logout", "", "https://vpn.test", login.CSRF, "", cookie, 204)
	request("GET", "/auth/me", "", "", "", "", cookie, 401)
	for _, route := range r.Routes() {
		if route.Path == "/api/v1/auth/login" || route.Path == "/api/v1/auth/redeem" {
			continue
		}
		path := strings.TrimPrefix(route.Path, "/api/v1")
		request(route.Method, path, "{}", "", "", "", nil, 401)
	}
}
func TestUserAPIRestrictionsAndUnassignedDevice(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	accounts, rootToken := seedAuth(t, db)
	root, err := accounts.Authenticate(rootToken, "api")
	if err != nil {
		t.Fatal(err)
	}
	invite, err := accounts.Invite(root.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	u, err := accounts.Redeem(invite.Token, "alice", "a long password")
	if err != nil {
		t.Fatal(err)
	}
	token, err := accounts.IssueToken(u.ID, "script")
	if err != nil {
		t.Fatal(err)
	}
	d := routing.New()
	defer func() { _ = d.Close() }()
	m, err := control.New(db, testCatalog{}, d, testPeers{}, func(vpn.VpnConfig, func([]byte)) (vpn.PacketGateway, error) { return testGateway{}, nil }, accounts)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	r := gin.New()
	SetupApiRouter(r.Group("/api/v1"), m, accounts)
	request := func(method, path, body string, want int) {
		t.Helper()
		req := httptest.NewRequest(method, "/api/v1"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token.Token)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
	}
	for _, path := range []string{"/credentials", "/admin/accounts", "/admin/invitations", "/admin/settings", "/admin/usage"} {
		request("GET", path, "", 403)
	}
	request("POST", "/admin/invitations", "", 403)
	request("POST", "/devices", fmt.Sprintf(`{"name":"Laptop","public_key":%q}`, testKey(3)), 201)
	request("GET", "/devices", "", 200)
}
