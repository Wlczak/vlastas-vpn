package api

import (
	"crypto/subtle"
	"github.com/Wlczak/vlastas-vpn/auth"
	"github.com/Wlczak/vlastas-vpn/control"
	"github.com/gin-gonic/gin"
	"net"
	"net/http"
	"strings"
)

type AuthOptions struct {
	SecureCookies bool
	PublicOrigin  string
}

func actor(c *gin.Context) auth.Principal                       { return c.MustGet("principal").(auth.Principal) }
func access(c *gin.Context, m *control.Manager) *control.Access { return m.For(actor(c).ID) }
func cookieName(o AuthOptions) string {
	if o.SecureCookies {
		return "__Host-vvpn_session"
	}
	return "vvpn_session"
}
func setCookie(c *gin.Context, o AuthOptions, value string, age int) {
	http.SetCookie(c.Writer, &http.Cookie{Name: cookieName(o), Value: value, Path: "/", MaxAge: age, Secure: o.SecureCookies, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}
func origin(c *gin.Context, o AuthOptions) bool {
	got := c.GetHeader("Origin")
	if got == "" {
		return true
	}
	expected := o.PublicOrigin
	if expected == "" {
		scheme := "http"
		if c.Request.TLS != nil {
			scheme = "https"
		}
		expected = scheme + "://" + c.Request.Host
	}
	if got != expected {
		failure(c, &auth.Error{Code: 403, Message: "request origin rejected"})
		return false
	}
	return true
}
func throttled(c *gin.Context, s *auth.Service) bool {
	remote, _, err := net.SplitHostPort(c.Request.RemoteAddr)
	if err != nil {
		remote = c.Request.RemoteAddr
	}
	if err = s.Allow(remote); err != nil {
		failure(c, err)
		return false
	}
	return true
}
func authRoutes(r *gin.RouterGroup, m *control.Manager, s *auth.Service, o AuthOptions) {
	r.Use(func(c *gin.Context) { c.Header("Cache-Control", "no-store"); c.Next() })
	r.POST("/auth/login", func(c *gin.Context) {
		if !origin(c, o) || !throttled(c, s) {
			return
		}
		var q struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if !body(c, &q) {
			return
		}
		token, p, err := s.Login(q.Username, q.Password)
		if err != nil {
			failure(c, err)
			return
		}
		setCookie(c, o, token.Token, 8*60*60)
		c.JSON(200, p)
	})
	r.POST("/auth/redeem", func(c *gin.Context) {
		if !origin(c, o) || !throttled(c, s) {
			return
		}
		var q struct {
			Token    string `json:"token"`
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if !body(c, &q) {
			return
		}
		a, err := s.Redeem(q.Token, q.Username, q.Password)
		if err != nil {
			failure(c, err)
			return
		}
		if a.Role == "admin" {
			if err = m.AdoptLegacy(a.ID); err != nil {
				failure(c, err)
				return
			}
		}
		c.JSON(201, a)
	})
	r.Use(func(c *gin.Context) {
		raw, kind := "", "session"
		if h := c.GetHeader("Authorization"); h != "" {
			var ok bool
			raw, ok = strings.CutPrefix(h, "Bearer ")
			if !ok {
				failure(c, &auth.Error{Code: 401, Message: "invalid authorization header"})
				c.Abort()
				return
			}
			kind = "api"
		} else {
			raw, _ = c.Cookie(cookieName(o))
		}
		p, err := s.Authenticate(raw, kind)
		if err != nil {
			failure(c, err)
			c.Abort()
			return
		}
		if kind == "session" && c.Request.Method != "GET" && c.Request.Method != "HEAD" && c.Request.Method != "OPTIONS" {
			if !origin(c, o) {
				c.Abort()
				return
			}
			if subtle.ConstantTimeCompare([]byte(p.CSRF), []byte(c.GetHeader("X-CSRF-Token"))) != 1 {
				failure(c, &auth.Error{Code: 403, Message: "CSRF token required"})
				c.Abort()
				return
			}
		}
		c.Set("principal", p)
		c.Next()
	})
	r.GET("/auth/me", func(c *gin.Context) { c.JSON(200, actor(c)) })
	r.POST("/auth/logout", func(c *gin.Context) {
		if err := s.Logout(actor(c)); err != nil {
			failure(c, err)
			return
		}
		setCookie(c, o, "", -1)
		c.Status(204)
	})
	r.POST("/auth/password", func(c *gin.Context) {
		var q struct {
			Old string `json:"old_password"`
			New string `json:"new_password"`
		}
		if !body(c, &q) {
			return
		}
		if err := s.ChangePassword(actor(c).ID, q.Old, q.New); err != nil {
			failure(c, err)
			return
		}
		setCookie(c, o, "", -1)
		c.Status(204)
	})
	r.GET("/auth/tokens", func(c *gin.Context) {
		v, err := s.Tokens(actor(c).ID)
		if err != nil {
			failure(c, err)
			return
		}
		c.JSON(200, v)
	})
	r.POST("/auth/tokens", func(c *gin.Context) {
		var q struct {
			Name string `json:"name"`
		}
		if !body(c, &q) {
			return
		}
		v, err := s.IssueToken(actor(c).ID, q.Name)
		if err != nil {
			failure(c, err)
			return
		}
		c.JSON(201, v)
	})
	r.DELETE("/auth/tokens/:id", func(c *gin.Context) {
		if err := s.RevokeToken(actor(c).ID, c.Param("id")); err != nil {
			failure(c, err)
			return
		}
		c.Status(204)
	})
	r.GET("/admin/invitations", func(c *gin.Context) {
		v, err := s.Invitations(actor(c).ID)
		if err != nil {
			failure(c, err)
			return
		}
		c.JSON(200, v)
	})
	r.DELETE("/admin/invitations/:id", func(c *gin.Context) {
		if err := s.RevokeInvitation(actor(c).ID, c.Param("id")); err != nil {
			failure(c, err)
			return
		}
		c.Status(204)
	})
	r.POST("/admin/invitations", func(c *gin.Context) {
		v, err := s.Invite(actor(c).ID, "")
		if err != nil {
			failure(c, err)
			return
		}
		c.JSON(201, v)
	})
	r.GET("/admin/accounts", func(c *gin.Context) {
		v, err := s.Accounts(actor(c).ID)
		if err != nil {
			failure(c, err)
			return
		}
		c.JSON(200, v)
	})
	r.PATCH("/admin/accounts/:id", func(c *gin.Context) {
		var q struct {
			Role    string `json:"role"`
			Enabled *bool  `json:"enabled"`
		}
		if !body(c, &q) {
			return
		}
		v, err := s.UpdateAccount(actor(c).ID, c.Param("id"), q.Role, q.Enabled)
		if err != nil {
			failure(c, err)
			return
		}
		if err = m.SyncAccounts(); err != nil {
			failure(c, err)
			return
		}
		c.JSON(200, v)
	})
	r.POST("/admin/accounts/:id/reset", func(c *gin.Context) {
		v, err := s.Invite(actor(c).ID, c.Param("id"))
		if err != nil {
			failure(c, err)
			return
		}
		c.JSON(201, v)
	})
}
