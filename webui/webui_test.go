package webui

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wlczak/vlastas-vpn/api"
	"github.com/Wlczak/vlastas-vpn/auth"
	"github.com/Wlczak/vlastas-vpn/control"
	"github.com/Wlczak/vlastas-vpn/routing"
	"github.com/Wlczak/vlastas-vpn/state"
	"github.com/Wlczak/vlastas-vpn/storage"
	"github.com/Wlczak/vlastas-vpn/vpn"
	"github.com/gin-gonic/gin"
)

type catalogFixture struct{}

func (catalogFixture) View() state.CatalogView {
	return state.CatalogView{FetchedAt: time.Now(), Locations: []state.MullvadServerLocation{{Hostname: "br-test", CountryName: "Brazil", CityName: "São Paulo", Pubkey: testKey(9), IPv4AddrIn: "127.0.0.1"}, {Hostname: "au-test", CountryName: "Australia", CityName: "Sydney", Pubkey: testKey(10), IPv4AddrIn: "127.0.0.1"}}}
}
func (c catalogFixture) Resolve(host string) (state.MullvadServerLocation, error) {
	for _, l := range c.View().Locations {
		if l.Hostname == host {
			return l, nil
		}
	}
	return state.MullvadServerLocation{}, &control.Error{Code: 404, Message: "relay not found"}
}

type peersFixture struct{}

func (peersFixture) AddPeer(string, string) error { return nil }
func (peersFixture) RemovePeer(string) error      { return nil }

type gatewayFixture struct{}

func (gatewayFixture) Send([]byte) error { return nil }
func (gatewayFixture) Close()            {}
func testKey(n byte) string {
	b := make([]byte, 32)
	b[0] = n
	return base64.StdEncoding.EncodeToString(b)
}

type fixture struct {
	router      *gin.Engine
	accounts    *auth.Service
	manager     *control.Manager
	db          *storage.Store
	admin, user auth.Account
}

const testPassword = "temporary browser test password"

func newFixture(t *testing.T) *fixture {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db, err := storage.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	accounts := auth.New(db.Database())
	invite, err := accounts.Bootstrap()
	if err != nil {
		t.Fatal(err)
	}
	admin, err := accounts.Redeem(invite.Token, "admin", testPassword)
	if err != nil {
		t.Fatal(err)
	}
	invitation, err := accounts.Invite(admin.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	user, err := accounts.Redeem(invitation.Token, "alice", testPassword)
	if err != nil {
		t.Fatal(err)
	}
	private, err := routing.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Save(storage.Snapshot{Settings: map[string]string{"down_private_key": private, "listen_port": "51821", "public_endpoint": "vpn.example:51821"}}); err != nil {
		t.Fatal(err)
	}
	dispatcher := routing.New()
	t.Cleanup(func() { _ = dispatcher.Close() })
	m, err := control.New(db, catalogFixture{}, dispatcher, peersFixture{}, func(vpn.VpnConfig, func([]byte)) (vpn.PacketGateway, error) { return gatewayFixture{}, nil }, accounts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	r := gin.New()
	r.Use(gin.Recovery())
	api.SetupApiRouter(r.Group("/api/v1"), m, accounts, api.AuthOptions{SecureCookies: false})
	Setup(r, m, accounts, api.AuthOptions{SecureCookies: false})
	return &fixture{r, accounts, m, db, admin, user}
}
func (f *fixture) request(method, path string, values url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://vpn.test"+path, strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w
}
func (f *fixture) login(t *testing.T, name string) (*http.Cookie, string) {
	t.Helper()
	token, p, err := f.accounts.Login(name, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: "vvpn_session", Value: token.Token}, p.CSRF
}
func TestBrowserRolesCSRFAndEscaping(t *testing.T) {
	f := newFixture(t)
	if w := f.request("GET", "/devices", nil, nil); w.Code != 303 || !strings.HasPrefix(w.Header().Get("Location"), "/login") {
		t.Fatal("unauthenticated page exposed")
	}
	user, csrf := f.login(t, "alice")
	for _, path := range []string{"/usage", "/settings", "/users", "/ui/usage", "/ui/keys", "/ui/users", "/ui/dialog/invite", "/ui/dialog/credential", "/ui/dialog/delete-credential"} {
		if w := f.request("GET", path, nil, user); w.Code != 403 {
			t.Fatalf("user allowed %s: %d", path, w.Code)
		}
	}
	if w := f.request("POST", "/ui/action/add-device", url.Values{"name": {"Laptop"}, "public_key": {testKey(1)}}, user); w.Code != 403 {
		t.Fatal("missing CSRF accepted")
	}
	if w := f.request("POST", "/ui/action/add-device", url.Values{"csrf": {csrf}, "name": {"<img src=x onerror=alert(1)>"}, "public_key": {testKey(1)}}, user); w.Code != 200 || !strings.Contains(w.Body.String(), "Device registered") {
		t.Fatalf("registration: %d %s", w.Code, w.Body.String())
	}
	page := f.request("GET", "/devices", nil, user)
	if page.Code != 200 || strings.Contains(page.Body.String(), "<img src=x") || !strings.Contains(page.Body.String(), "&lt;img") {
		t.Fatal("device name not escaped")
	}
	adminDevice, err := f.manager.For(f.admin.ID).AddDevice(testKey(2), "", "", "Private admin device")
	if err != nil {
		t.Fatal(err)
	}
	w := f.request("GET", "/ui/dialog/device?id="+adminDevice.ID, nil, user)
	if w.Code != 404 || strings.Contains(w.Body.String(), "Private admin device") {
		t.Fatal("foreign device disclosed")
	}
	w = f.request("GET", "/devices", nil, user)
	if strings.Contains(w.Body.String(), "Private admin device") {
		t.Fatal("foreign device listed")
	}
	// Origin is checked independently of a valid form token.
	req := httptest.NewRequest("POST", "http://vpn.test/ui/action/add-device", strings.NewReader(url.Values{"csrf": {csrf}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.test")
	req.AddCookie(user)
	out := httptest.NewRecorder()
	f.router.ServeHTTP(out, req)
	if out.Code != 403 {
		t.Fatal("cross-origin form accepted")
	}
	root, _ := f.login(t, "admin")
	for _, path := range []string{"/devices", "/locations", "/usage", "/settings", "/settings?section=keys", "/settings?section=history", "/users", "/account", "/account?section=tokens"} {
		w = f.request("GET", path, nil, root)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
	}
}

func TestLiveRefreshFragmentsPreserveFiltersAndIdleTimeout(t *testing.T) {
	f := newFixture(t)
	cookie, _ := f.login(t, "admin")
	root := f.manager.For(f.admin.ID)
	for i, name := range []string{"Laptop", "Phone"} {
		if _, err := root.AddDevice(testKey(byte(i+1)), "", "", name); err != nil {
			t.Fatal(err)
		}
	}
	idle := time.Now().Add(10 * time.Minute).Unix()
	if _, err := f.db.Database().Exec("UPDATE auth_tokens SET idle_until=? WHERE kind='session'", idle); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, id, includes, excludes string }{
		{"/ui/board?q=Laptop", "board", "Laptop", "Phone"},
		{"/ui/board?view=locations", "board", "Mullvad keys free", "Phone"},
		{"/ui/usage?days=7&device_id=old-device", "usage-results", "days=7&amp;user_id=&amp;device_id=old-device", "<form"},
		{"/ui/keys", "keys", "No registered keys", "<form"},
		{"/ui/users", "user-lists", "Pending invitations", "<h1>"},
		{"/ui/tokens", "tokens", "No personal tokens", "<h1>"},
	} {
		w := f.request("GET", tc.path, nil, cookie)
		body := w.Body.String()
		if w.Code != 200 || !strings.Contains(body, `id="`+tc.id+`"`) || !strings.Contains(body, `hx-trigger="every 5s"`) ||
			!strings.Contains(body, tc.includes) || strings.Contains(body, tc.excludes) || strings.Contains(body, "<!doctype html>") {
			t.Fatalf("%s did not return the expected live fragment: %d %s", tc.path, w.Code, body)
		}
	}
	var savedIdle int64
	if err := f.db.Database().QueryRow("SELECT idle_until FROM auth_tokens WHERE kind='session'").Scan(&savedIdle); err != nil || savedIdle != idle {
		t.Fatalf("background refresh changed session idle expiry: %d, %v", savedIdle, err)
	}
	w := f.request("GET", "/settings?section=general", nil, cookie)
	if w.Code != 200 || strings.Contains(w.Body.String(), "data-poll") {
		t.Fatal("editable settings should be outside background polling")
	}
}
func TestBrowserAuthAndLocalAssets(t *testing.T) {
	f := newFixture(t)
	w := f.request("POST", "/login", url.Values{"username": {"admin"}, "password": {testPassword}}, nil)
	if w.Code != 303 || len(w.Result().Cookies()) != 1 {
		t.Fatal("browser sign-in failed")
	}
	cookie := w.Result().Cookies()[0]
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatal("unsafe session cookie")
	}
	if got := f.request("GET", "/assets/htmx.min.js", nil, nil); got.Code != 200 || !strings.Contains(got.Body.String(), "2.0.11") {
		t.Fatal("embedded runtime unavailable")
	}
	w = f.request("GET", "/devices", nil, cookie)
	if w.Header().Get("Content-Security-Policy") == "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("missing page protections")
	}
}

// Opt-in server for real-browser verification. Normal go test runs skip it.
func TestBrowserServingHarness(t *testing.T) {
	path := os.Getenv("VVPN_BROWSER_FIXTURE")
	if path == "" {
		t.Skip("browser harness not requested")
	}
	f := newFixture(t)
	for i, host := range []string{"br-test", "au-test"} {
		_, err := f.manager.For(f.admin.ID).CreateCredential(host, testKey(byte(20+i*8)), "10.64.0."+string(rune('2'+i)), 51820)
		if err != nil {
			t.Fatal(err)
		}
		g, _, err := f.manager.For(f.admin.ID).CreateGroup([]string{"Brazil", "Australia"}[i], "", host)
		if err != nil {
			t.Fatal(err)
		}
		f.manager.Tick()
		if _, err = f.manager.For(f.user.ID).AddDevice(testKey(byte(30+i)), g.ID, "", []string{"Work laptop", "Phone"}[i]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.manager.For(f.user.ID).AddDevice(testKey(35), "", "", "Home desktop"); err != nil {
		t.Fatal(err)
	}

	// Historical fixtures exercise archived attribution without a real upstream.
	liveDevices, e := f.manager.For(f.user.ID).Devices()
	if e != nil {
		t.Fatal(e)
	}
	for _, d := range liveDevices {
		if d.GroupID != "" {
			if _, e = f.db.Database().Exec("INSERT INTO usage_buckets VALUES(?,?,?,?,?,?)", time.Now().Truncate(5*time.Minute).Unix(), d.ID, d.OwnerID, d.GroupID, 4096, 16384); e != nil {
				t.Fatal(e)
			}
		}
	}
	retired, e := f.manager.For(f.user.ID).AddDevice(testKey(55), "", "", "Retired laptop")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.db.Database().Exec("INSERT INTO usage_buckets VALUES(?,?,?,?,?,?)", time.Now().Truncate(5*time.Minute).Unix(), retired.ID, retired.OwnerID, "", 1024, 8192); e != nil {
		t.Fatal(e)
	}
	if e = f.manager.For(f.user.ID).RevokeDevice(retired.ID); e != nil {
		t.Fatal(e)
	}
	server := httptest.NewServer(f.router)
	defer server.Close()
	raw, err := json.Marshal(map[string]string{"url": server.URL, "password": testPassword})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(20 * time.Minute)
	defer deadline.Stop()
	for {
		select {
		case <-deadline.C:
			t.Fatal("browser harness timed out")
		case <-ticker.C:
			f.manager.Tick()
			if _, err = os.Stat(path + ".stop"); err == nil {
				return
			}
		}
	}
}

func TestPendingLocationIsVisibleButNotAnAssignmentDestination(t *testing.T) {
	f := newFixture(t)
	root := f.manager.For(f.admin.ID)
	if _, err := root.CreateCredential("Key", testKey(88), "10.64.0.12", 51820); err != nil {
		t.Fatal(err)
	}
	g, _, err := root.CreateGroup("Starting location", "", "br-test")
	if err != nil {
		t.Fatal(err)
	}
	groups, err := root.Groups()
	if err != nil || len(groups) != 1 || !groups[0].Pending || groups[0].PendingPhase != "starting" {
		t.Fatalf("pending status: %+v %v", groups, err)
	}
	cookie, _ := f.login(t, "alice")
	w := f.request("GET", "/devices", nil, cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Starting tunnel") {
		t.Fatal("desired startup hidden behind stopped runtime")
	}
	w = f.request("GET", "/ui/dialog/add-device", nil, cookie)
	if strings.Contains(w.Body.String(), "value=\""+g.ID+"\"") {
		t.Fatal("pending group offered as destination")
	}
	f.manager.Tick()
	w = f.request("GET", "/ui/dialog/add-device", nil, cookie)
	if !strings.Contains(w.Body.String(), "value=\""+g.ID+"\"") {
		t.Fatal("ready group unavailable")
	}
}

func TestSecureBrowserCookieAndUnauthenticatedFragment(t *testing.T) {
	f := newFixture(t)
	r := gin.New()
	Setup(r, f.manager, f.accounts)
	req := httptest.NewRequest("POST", "https://vpn.test/login", strings.NewReader(url.Values{"username": {"admin"}, "password": {testPassword}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	cookies := w.Result().Cookies()
	if w.Code != 303 || len(cookies) != 1 || cookies[0].Name != "__Host-vvpn_session" || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatal("production session cookie is unsafe")
	}
	req = httptest.NewRequest("GET", "https://vpn.test/ui/board", nil)
	req.Header.Set("HX-Request", "true")
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != 401 || w.Header().Get("HX-Redirect") != "/login" {
		t.Fatal("unauthenticated fragment did not redirect to normal sign-in")
	}
}

func TestLoginRedirectOnlyReportsActualExpiration(t *testing.T) {
	f := newFixture(t)
	session := func() (auth.Token, auth.Principal) {
		t.Helper()
		token, p, err := f.accounts.Login("alice", testPassword)
		if err != nil {
			t.Fatal(err)
		}
		return token, p
	}
	idle, idlePrincipal := session()
	lifetime, lifetimePrincipal := session()
	revoked, revokedPrincipal := session()
	if _, err := f.db.Database().Exec("UPDATE auth_tokens SET idle_until=0 WHERE id=?", idlePrincipal.TokenID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Database().Exec("UPDATE auth_tokens SET expires=0 WHERE id=?", lifetimePrincipal.TokenID); err != nil {
		t.Fatal(err)
	}
	if err := f.accounts.Logout(revokedPrincipal); err != nil {
		t.Fatal(err)
	}
	apiToken, err := f.accounts.IssueToken(f.user.ID, "test")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, raw, redirect string
	}{
		{"missing", "", "/login"},
		{"empty", "", "/login"},
		{"malformed", "bad-cookie", "/login"},
		{"unknown", strings.Repeat("x", 43), "/login"},
		{"revoked", revoked.Token, "/login"},
		{"wrong kind", apiToken.Token, "/login"},
		{"idle timeout", idle.Token, "/login?expired=1"},
		{"lifetime timeout", lifetime.Token, "/login?expired=1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, fragment := range []bool{false, true} {
				path, status, header := "/", http.StatusSeeOther, "Location"
				if fragment {
					path, status, header = "/ui/board", http.StatusUnauthorized, "HX-Redirect"
				}
				req := httptest.NewRequest("GET", "http://vpn.test"+path, nil)
				if tc.name != "missing" {
					req.AddCookie(&http.Cookie{Name: "vvpn_session", Value: tc.raw})
				}
				if fragment {
					req.Header.Set("HX-Request", "true")
				}
				w := httptest.NewRecorder()
				f.router.ServeHTTP(w, req)
				if w.Code != status || w.Header().Get(header) != tc.redirect {
					t.Fatalf("fragment=%v: got status %d, redirect %q; want %d, %q", fragment, w.Code, w.Header().Get(header), status, tc.redirect)
				}
			}
		})
	}
}
