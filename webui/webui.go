// Package webui serves the embedded, server-rendered management interface.
package webui

import (
	"bytes"
	"crypto/subtle"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wlczak/vlastas-vpn/api"
	"github.com/Wlczak/vlastas-vpn/auth"
	"github.com/Wlczak/vlastas-vpn/control"
	"github.com/Wlczak/vlastas-vpn/routing"
	"github.com/Wlczak/vlastas-vpn/storage"
	"github.com/gin-gonic/gin"
)

//go:embed *.html assets/*
var files embed.FS

type Handler struct {
	manager   *control.Manager
	accounts  *auth.Service
	options   api.AuthOptions
	templates *template.Template
}
type Device struct {
	control.DeviceStatus
	Owner string
	Busy  bool
}
type Group struct {
	control.GroupStatus
	Owner   string
	Devices []Device
	Manage  bool
	Member  bool
	Busy    bool
}
type UsageRow struct {
	ID, Name, UserID, Username, GroupID, GroupName string
	Removed                                        bool
	Upload, Download                               uint64
}
type Page struct {
	Sessions                                                           []routing.Session
	Traffic                                                            uint64
	TrafficAvailable                                                   bool
	DeviceOptions, GroupOptions                                        []Option
	Assignments                                                        map[string]string
	Screen, Section, Error, Message, Search, DeviceID, UserID, GroupID string
	Principal                                                          auth.Principal
	Groups                                                             []Group
	Unassigned                                                         []Device
	Devices                                                            []Device
	Operations                                                         []storage.Operation
	Online, Available, Total, Days                                     int
	Settings                                                           control.Settings
	Credentials                                                        []storage.Credential
	Accounts                                                           []auth.Account
	Tokens                                                             []auth.Token
	Invitations                                                        []auth.Invitation
	Usage                                                              []UsageRow
	Upload, Download                                                   uint64
	FlowLimitDrops                                                     uint64
	UploadRate, DownloadRate                                           float64
}

func bytesText(n uint64) string {
	units := []string{"B", "KB", "MB", "GB", "TB"}
	v := float64(n)
	i := 0
	for v >= 1000 && i < len(units)-1 {
		v /= 1000
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%d B", n)
	}
	return fmt.Sprintf("%.1f %s", v, units[i])
}
func dateText(t time.Time) string {
	if t.IsZero() {
		return "Never"
	}
	return t.UTC().Format("02 Jan 2006, 15:04 UTC")
}
func recent(t time.Time) string {
	if t.IsZero() {
		return "Never"
	}
	d := time.Since(t)
	if d < time.Minute {
		return "Just now"
	}
	if d < time.Hour {
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	}
	if d < 24*time.Hour {
		return fmt.Sprintf("%d hr ago", int(d.Hours()))
	}
	return t.UTC().Format("02 Jan, 15:04 UTC")
}
func status(s string) string {
	switch s {
	case "draining":
		return "Finishing existing traffic"
	case "stopping":
		return "Stopping old tunnel"
	case "starting":
		return "Starting tunnel"
	case "connected":
		return "Tunnel ready"
	case "stopped":
		return "Stopped"
	case "failed":
		return "Failed"
	case "completed":
		return "Completed"
	}
	return s
}
func Setup(r *gin.Engine, m *control.Manager, a *auth.Service, options ...api.AuthOptions) {
	o := api.AuthOptions{SecureCookies: true}
	if len(options) > 0 {
		o = options[0]
	}
	funcs := template.FuncMap{"bytes": bytesText, "rate": func(v float64) string {
		if v < 0 {
			v = 0
		}
		return bytesText(uint64(v)) + "/s"
	}, "date": dateText, "recent": recent, "status": status, "add": func(a, b uint64) uint64 { return a + b }, "equal": func(a, b string) bool { return a == b }}
	h := &Handler{manager: m, accounts: a, options: o, templates: template.Must(template.New("web").Funcs(funcs).ParseFS(files, "*.html"))}
	assets, _ := fs.Sub(files, "assets")
	r.GET("/assets/*path", gin.WrapH(http.StripPrefix("/assets/", http.FileServer(http.FS(assets)))))
	public := r.Group("")
	public.Use(h.headers)
	public.GET("/login", h.loginPage)
	public.POST("/login", h.login)
	public.GET("/accept-invite", h.invitePage)
	public.POST("/accept-invite", h.redeem)
	secured := r.Group("")
	secured.Use(h.headers, func(c *gin.Context) { h.session(c, true) })
	secured.GET("/", func(c *gin.Context) { h.redirect(c, "/devices") })
	for _, path := range []string{"devices", "locations", "usage", "settings", "users", "account"} {
		secured.GET("/"+path, h.page)
	}
	refresh := r.Group("/ui", h.headers, func(c *gin.Context) { h.session(c, false) })
	refresh.GET("/board", h.board)
	refresh.GET("/usage", func(c *gin.Context) { h.screen(c, "usage", "", "usage-results") })
	refresh.GET("/keys", func(c *gin.Context) { h.screen(c, "settings", "keys", "keys") })
	refresh.GET("/users", func(c *gin.Context) { h.screen(c, "users", "", "user-lists") })
	refresh.GET("/tokens", func(c *gin.Context) { h.screen(c, "account", "tokens", "tokens") })
	secured.GET("/ui/dialog/:kind", h.dialog)
	secured.POST("/ui/action/:kind", h.action)
	secured.POST("/logout", h.logout)
}
func (h *Handler) headers(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Referrer-Policy", "same-origin")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("X-Frame-Options", "DENY")
	c.Header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	c.Next()
}
func (h *Handler) cookieName() string {
	if h.options.SecureCookies {
		return "__Host-vvpn_session"
	}
	return "vvpn_session"
}
func (h *Handler) setCookie(c *gin.Context, value string, age int) {
	http.SetCookie(c.Writer, &http.Cookie{Name: h.cookieName(), Value: value, Path: "/", MaxAge: age, Secure: h.options.SecureCookies, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}
func (h *Handler) origin(c *gin.Context) bool {
	got := c.GetHeader("Origin")
	if got == "" {
		return true
	}
	expected := h.options.PublicOrigin
	if expected == "" {
		scheme := "http"
		if c.Request.TLS != nil {
			scheme = "https"
		}
		expected = scheme + "://" + c.Request.Host
	}
	return got == expected
}
func (h *Handler) session(c *gin.Context, renew bool) {
	raw, _ := c.Cookie(h.cookieName())
	var p auth.Principal
	var err error
	if renew {
		p, err = h.accounts.Authenticate(raw, "session")
	} else {
		p, err = h.accounts.CheckSession(raw)
	}
	if err != nil {
		loginPath := "/login"
		if errors.Is(err, auth.ErrExpired) {
			loginPath += "?expired=1"
		}
		if c.GetHeader("HX-Request") == "true" {
			c.Header("HX-Redirect", loginPath)
			c.Status(401)
		} else {
			c.Redirect(http.StatusSeeOther, loginPath)
		}
		c.Abort()
		return
	}
	c.Set("browser", p)
	if c.Request.Method == http.MethodPost {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
		if err = c.Request.ParseForm(); err != nil {
			h.problem(c, 400, "The form is too large or could not be read.")
			c.Abort()
			return
		}
		if !h.origin(c) || subtle.ConstantTimeCompare([]byte(p.CSRF), []byte(c.PostForm("csrf"))) != 1 {
			h.problem(c, 403, "The form expired. Reload the page and try again.")
			c.Abort()
			return
		}
	}
	c.Next()
}
func principal(c *gin.Context) auth.Principal            { return c.MustGet("browser").(auth.Principal) }
func (h *Handler) access(c *gin.Context) *control.Access { return h.manager.For(principal(c).ID) }
func (h *Handler) render(c *gin.Context, code int, name string, data any) {
	var b bytes.Buffer
	if err := h.templates.ExecuteTemplate(&b, name, data); err != nil {
		log.Printf("render %s: %v", name, err)
		c.String(500, "The page could not be rendered.")
		return
	}
	c.Data(code, "text/html; charset=utf-8", b.Bytes())
}
func (h *Handler) redirect(c *gin.Context, path string) {
	if c.GetHeader("HX-Request") == "true" {
		c.Header("HX-Redirect", path)
		c.Status(200)
	} else {
		c.Redirect(http.StatusSeeOther, path)
	}
}
func (h *Handler) navigate(c *gin.Context, path string) {
	if c.GetHeader("HX-Request") == "true" {
		c.Header("HX-Location", fmt.Sprintf(`{"path":%q,"target":"#app","select":"#app","swap":"outerHTML"}`, path))
		c.Status(200)
	} else {
		c.Redirect(http.StatusSeeOther, path)
	}
}
func errorText(err error) string {
	var ae *auth.Error
	var ce *control.Error
	if errors.As(err, &ae) {
		return ae.Message
	}
	if errors.As(err, &ce) {
		return ce.Message
	}
	log.Printf("web service error: %v", err)
	return "The service is temporarily unavailable. Please try again."
}
func errorCode(err error) int {
	var ae *auth.Error
	var ce *control.Error
	if errors.As(err, &ae) {
		return ae.Code
	}
	if errors.As(err, &ce) {
		return ce.Code
	}
	return 503
}
func (h *Handler) problem(c *gin.Context, code int, message string) {
	p := Page{Screen: "error", Error: message}
	if v, ok := c.Get("browser"); ok {
		p.Principal = v.(auth.Principal)
	}
	h.render(c, code, "page", p)
}
func (h *Handler) admin(c *gin.Context) bool {
	if principal(c).Role != "admin" {
		h.problem(c, 403, "Administrator access is required.")
		return false
	}
	return true
}
func (h *Handler) load(c *gin.Context) (Page, error) {
	p := Page{Principal: principal(c), Search: c.Query("q")}
	a := h.access(c)
	groups, err := a.Groups()
	if err != nil {
		return p, err
	}
	devices, err := a.Devices()
	if err != nil {
		return p, err
	}
	ops, err := a.Operations()
	if err != nil {
		return p, err
	}
	pool, err := a.Pool()
	if err != nil {
		return p, err
	}
	if p.Principal.Role == "admin" {
		up, down, e := a.TrafficTotals()
		if e == nil {
			p.Traffic = up + down
			p.TrafficAvailable = true
		}
	}
	p.Available = pool["available"]
	p.Total = pool["total"]
	names := map[string]string{p.Principal.ID: p.Principal.Username}
	if p.Principal.Role == "admin" {
		p.Accounts, err = h.accounts.Accounts(p.Principal.ID)
		if err != nil {
			return p, err
		}
		for _, u := range p.Accounts {
			names[u.ID] = u.Username
		}
	}
	owner := func(id string) string {
		if id == p.Principal.ID {
			return "You"
		}
		if name := names[id]; name != "" {
			return name
		}
		return "Another member"
	}
	busy := map[string]bool{}
	for _, g := range groups {
		if g.Pending {
			busy[g.ID] = true
		}
	}
	deviceBusy := map[string]bool{}
	for _, o := range ops {
		if o.Phase != "completed" && o.Phase != "failed" {
			if o.DeviceID != "" {
				deviceBusy[o.DeviceID] = true
			} else {
				busy[o.GroupID] = true
			}
		}
	}
	matches := func(d Device) bool {
		return p.Search == "" || strings.Contains(strings.ToLower(d.Name+" "+d.Owner+" "+d.Address), strings.ToLower(p.Search))
	}
	for _, d := range devices {
		v := Device{DeviceStatus: d, Owner: owner(d.OwnerID), Busy: deviceBusy[d.ID] || busy[d.GroupID]}
		p.Devices = append(p.Devices, v)
		if d.Active {
			p.Online++
		}
		if d.GroupID == "" && matches(v) {
			p.Unassigned = append(p.Unassigned, v)
		}
	}
	for _, g := range groups {
		v := Group{GroupStatus: g, Owner: owner(g.OwnerID), Manage: g.OwnerID == p.Principal.ID || p.Principal.Role == "admin", Busy: busy[g.ID] || g.Pending}
		if g.PendingPhase != "" {
			v.Phase = g.PendingPhase
		}
		for _, d := range p.Devices {
			if d.GroupID == g.ID {
				if matches(d) {
					v.Devices = append(v.Devices, d)
				}
				if d.OwnerID == p.Principal.ID {
					v.Member = true
				}
			}
		}
		p.Groups = append(p.Groups, v)
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].CreatedAt.After(ops[j].CreatedAt) })
	p.Operations = ops
	if len(p.Operations) > 12 {
		p.Operations = p.Operations[:12]
	}
	return p, nil
}
func (h *Handler) page(c *gin.Context) {
	h.screen(c, strings.TrimPrefix(c.Request.URL.Path, "/"), c.DefaultQuery("section", "general"), "page")
}

func (h *Handler) screen(c *gin.Context, screen, section, fragment string) {
	if (screen == "usage" || screen == "settings" || screen == "users") && !h.admin(c) {
		return
	}
	p := Page{Principal: principal(c), Screen: screen, Section: section}
	a := h.access(c)
	var err error
	if c.Query("saved") == "1" {
		p.Message = "Settings saved."
	}
	switch screen {
	case "devices", "locations":
		p, err = h.load(c)
		p.Screen = screen
	case "settings":
		if section == "keys" {
			p.Credentials, err = a.Credentials()
			if err == nil {
				var groups []control.GroupStatus
				groups, err = a.Groups()
				p.Assignments = make(map[string]string, len(groups))
				for _, g := range groups {
					p.Assignments[g.CredentialID] = g.Name
				}
			}
		} else {
			p.Settings, err = a.Settings()
		}
	case "users":
		p.Accounts, err = h.accounts.Accounts(p.Principal.ID)
		if err == nil {
			p.Invitations, err = h.accounts.Invitations(p.Principal.ID)
		}
	case "account":
		if section == "tokens" {
			p.Tokens, err = h.accounts.Tokens(p.Principal.ID)
		}
	case "usage":
		err = h.loadUsage(c, &p, fragment == "page")
	}
	if err != nil {
		h.problem(c, errorCode(err), errorText(err))
		return
	}
	h.render(c, 200, fragment, p)
}

func (h *Handler) loadUsage(c *gin.Context, p *Page, filters bool) error {
	a := h.access(c)
	p.DeviceID = c.Query("device_id")
	p.UserID = c.Query("user_id")
	p.GroupID = c.Query("group_id")
	p.Days = 30
	if raw := c.Query("days"); raw != "" {
		days, err := strconv.Atoi(raw)
		if err != nil {
			return &control.Error{Code: 400, Message: "Choose a history range between 1 and 365 days."}
		}
		p.Days = days
	}
	if filters {
		var err error
		p.Accounts, err = h.accounts.Accounts(p.Principal.ID)
		if err != nil {
			return err
		}
		resources, err := a.ReportingResources()
		if err != nil {
			return err
		}
		for _, r := range resources {
			label := r.Name
			if r.Removed {
				label += " (removed)"
			}
			if len(r.ID) > 6 {
				label += " · " + r.ID[:6]
			}
			option := Option{r.ID, label}
			switch r.Kind {
			case "device":
				p.DeviceOptions = append(p.DeviceOptions, option)
			case "group":
				p.GroupOptions = append(p.GroupOptions, option)
			}
		}
		if p.DeviceID != "" {
			found := false
			for _, o := range p.DeviceOptions {
				if o.Value == p.DeviceID {
					found = true
				}
			}
			if !found {
				p.DeviceOptions = append(p.DeviceOptions, Option{p.DeviceID, p.DeviceID})
			}
		}
		if p.GroupID != "" {
			found := false
			for _, o := range p.GroupOptions {
				if o.Value == p.GroupID {
					found = true
				}
			}
			if !found {
				p.GroupOptions = append(p.GroupOptions, Option{p.GroupID, p.GroupID})
			}
		}
	}
	stats, err := a.UsageReport(p.UserID, p.GroupID, p.DeviceID, p.Days)
	if err != nil {
		return err
	}
	p.UploadRate = stats.Live.UploadPerSecond
	p.DownloadRate = stats.Live.DownloadPerSecond
	p.FlowLimitDrops = stats.FlowLimitDrops
	if p.DeviceID != "" {
		p.Sessions, err = a.DeviceSessions(p.UserID, p.GroupID, p.DeviceID, p.Days)
		if err != nil {
			return err
		}
	}
	rows := map[string]*UsageRow{}
	for _, s := range stats.History {
		key := s.DeviceID + "/" + s.UserID + "/" + s.GroupID
		v := rows[key]
		if v == nil {
			v = &UsageRow{ID: s.DeviceID, Name: s.DeviceName, Removed: s.Removed, UserID: s.UserID, Username: s.Username, GroupID: s.GroupID, GroupName: s.GroupName}
			rows[key] = v
		}
		v.Upload += s.Upload
		v.Download += s.Download
		p.Upload += s.Upload
		p.Download += s.Download
	}
	for _, v := range rows {
		p.Usage = append(p.Usage, *v)
	}
	sort.Slice(p.Usage, func(i, j int) bool {
		return p.Usage[i].Upload+p.Usage[i].Download > p.Usage[j].Upload+p.Usage[j].Download
	})
	return nil
}
func (h *Handler) board(c *gin.Context) {
	screen := "devices"
	if c.Query("view") == "locations" {
		screen = "locations"
	}
	h.screen(c, screen, "", "board-refresh")
}
func (h *Handler) loginPage(c *gin.Context) {
	p := Page{Screen: "login"}
	if c.Query("expired") == "1" {
		p.Message = "Your session ended. Sign in again to continue."
	}
	if c.Query("reset") == "1" {
		p.Message = "Password saved. Sign in again to continue."
	}
	if c.Query("created") == "1" {
		p.Message = "Account ready. You can sign in now."
	}
	h.render(c, 200, "page", p)
}
func (h *Handler) invitePage(c *gin.Context) {
	h.render(c, 200, "page", Page{Screen: "invite", Section: c.Query("reset")})
}
func (h *Handler) authForm(c *gin.Context) bool {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16<<10)
	if !h.origin(c) {
		h.problem(c, 403, "Request origin rejected.")
		return false
	}
	if err := c.Request.ParseForm(); err != nil {
		h.problem(c, 400, "Invalid form.")
		return false
	}
	remote, _, e := net.SplitHostPort(c.Request.RemoteAddr)
	if e != nil {
		remote = c.Request.RemoteAddr
	}
	if err := h.accounts.Allow(remote); err != nil {
		h.problem(c, errorCode(err), errorText(err))
		return false
	}
	return true
}
func (h *Handler) login(c *gin.Context) {
	if !h.authForm(c) {
		return
	}
	token, _, err := h.accounts.Login(c.PostForm("username"), c.PostForm("password"))
	if err != nil {
		h.render(c, errorCode(err), "page", Page{Screen: "login", Error: errorText(err)})
		return
	}
	h.setCookie(c, token.Token, 8*60*60)
	h.redirect(c, "/devices")
}
func (h *Handler) redeem(c *gin.Context) {
	if !h.authForm(c) {
		return
	}
	if c.PostForm("password") != c.PostForm("confirm_password") {
		h.render(c, 400, "page", Page{Screen: "invite", Section: c.PostForm("reset"), Error: "The passwords do not match."})
		return
	}
	a, err := h.accounts.Redeem(c.PostForm("token"), c.PostForm("username"), c.PostForm("password"))
	if err == nil && a.Role == "admin" {
		err = h.manager.AdoptLegacy(a.ID)
	}
	if err != nil {
		h.render(c, errorCode(err), "page", Page{Screen: "invite", Section: c.PostForm("reset"), Error: errorText(err)})
		return
	}
	if c.PostForm("reset") == "1" {
		h.redirect(c, "/login?reset=1")
	} else {
		h.redirect(c, "/login?created=1")
	}
}
func (h *Handler) logout(c *gin.Context) {
	if err := h.accounts.Logout(principal(c)); err != nil {
		h.problem(c, errorCode(err), errorText(err))
		return
	}
	h.setCookie(c, "", -1)
	h.redirect(c, "/login")
}
