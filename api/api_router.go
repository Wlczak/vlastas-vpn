// Package api exposes authenticated management endpoints. Browser mutations
// require CSRF protection; personal bearer tokens use the same service policies.
package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/Wlczak/vlastas-vpn/auth"
	"github.com/Wlczak/vlastas-vpn/control"
	"github.com/Wlczak/vlastas-vpn/storage"
	"github.com/gin-gonic/gin"
)

func failure(c *gin.Context, err error) {
	var e *control.Error
	if errors.As(err, &e) {
		c.JSON(e.Code, gin.H{"error": gin.H{"message": e.Message}})
	} else if ae := new(auth.Error); errors.As(err, &ae) {
		c.JSON(ae.Code, gin.H{"error": gin.H{"message": ae.Message}})
	} else {
		c.JSON(503, gin.H{"error": gin.H{"message": "service unavailable"}})
	}
}
func missing(c *gin.Context) { failure(c, &control.Error{Code: 404, Message: "resource not found"}) }
func body(c *gin.Context, v any) bool {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
	dec := json.NewDecoder(c.Request.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		failure(c, &control.Error{Code: 400, Message: "invalid JSON request"})
		return false
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		failure(c, &control.Error{Code: 400, Message: "request must contain one JSON object"})
		return false
	}
	return true
}
func SetupApiRouter(r *gin.RouterGroup, m *control.Manager, accounts *auth.Service, options ...AuthOptions) *gin.RouterGroup {
	o := AuthOptions{SecureCookies: true}
	if len(options) > 0 {
		o = options[0]
	}
	authRoutes(r, m, accounts, o)
	r.GET("/server", func(c *gin.Context) {
		v, err := access(c, m).ServerInfo()
		if err != nil {
			failure(c, err)
			return
		}
		c.JSON(200, v)
	})
	r.GET("/credential-pool", func(c *gin.Context) {
		v, err := access(c, m).Pool()
		if err != nil {
			failure(c, err)
			return
		}
		c.JSON(200, v)
	})
	r.GET("/locations", func(c *gin.Context) {
		v, err := access(c, m).Locations()
		if err != nil {
			failure(c, err)
			return
		}
		if v.FetchedAt.IsZero() {
			c.JSON(503, v)
			return
		}
		c.JSON(200, v)
	})
	r.GET("/credentials", func(c *gin.Context) {
		v, err := access(c, m).Credentials()
		if err != nil {
			failure(c, err)
			return
		}
		c.JSON(200, v)
	})
	r.POST("/credentials", func(c *gin.Context) {
		var q struct {
			Name       string `json:"name"`
			PrivateKey string `json:"private_key"`
			Address    string `json:"address"`
			Port       uint16 `json:"port"`
		}
		if !body(c, &q) {
			return
		}
		v, err := access(c, m).CreateCredential(q.Name, q.PrivateKey, q.Address, q.Port)
		if err != nil {
			failure(c, err)
			return
		}
		c.JSON(201, v)
	})
	r.GET("/credentials/:id", func(c *gin.Context) {
		items, err := access(c, m).Credentials()
		if err != nil {
			failure(c, err)
			return
		}
		for _, v := range items {
			if v.ID == c.Param("id") {
				c.JSON(200, v)
				return
			}
		}
		missing(c)
	})
	r.DELETE("/credentials/:id", func(c *gin.Context) {
		if err := access(c, m).DeleteCredential(c.Param("id")); err != nil {
			failure(c, err)
			return
		}
		c.Status(204)
	})
	r.GET("/groups", func(c *gin.Context) {
		v, err := access(c, m).Groups()
		if err != nil {
			failure(c, err)
			return
		}
		c.JSON(200, v)
	})
	r.POST("/groups", func(c *gin.Context) {
		var q struct {
			Name         string `json:"name"`
			CredentialID string `json:"credential_id"`
			Hostname     string `json:"hostname"`
		}
		if !body(c, &q) {
			return
		}
		g, o, err := access(c, m).CreateGroup(q.Name, q.CredentialID, q.Hostname)
		if err != nil {
			failure(c, err)
			return
		}
		c.Header("Location", "/api/v1/operations/"+o.ID)
		c.JSON(202, gin.H{"group": g, "operation": o})
	})
	r.GET("/groups/:id", func(c *gin.Context) {
		items, err := access(c, m).Groups()
		if err != nil {
			failure(c, err)
			return
		}
		for _, g := range items {
			if g.ID == c.Param("id") {
				c.JSON(200, g)
				return
			}
		}
		missing(c)
	})
	action := func(kind string) gin.HandlerFunc {
		return func(c *gin.Context) {
			hostname := ""
			if kind == "location" {
				var q struct {
					Hostname string `json:"hostname"`
				}
				if !body(c, &q) {
					return
				}
				hostname = q.Hostname
			}
			force := c.Query("force") == "true"
			o, err := access(c, m).GroupAction(c.Param("id"), kind, hostname, force)
			if err != nil {
				failure(c, err)
				return
			}
			accepted(c, o)
		}
	}
	r.POST("/groups/:id/location", action("location"))
	r.POST("/groups/:id/start", action("start"))
	r.POST("/groups/:id/stop", action("stop"))
	r.DELETE("/groups/:id", action("delete"))
	r.GET("/devices", func(c *gin.Context) {
		v, err := access(c, m).Devices()
		if err != nil {
			failure(c, err)
			return
		}
		c.JSON(200, v)
	})
	r.POST("/devices", func(c *gin.Context) {
		var q struct {
			Name               string                      `json:"name"`
			PublicKey          string                      `json:"public_key"`
			GroupID            string                      `json:"group_id"`
			Address            string                      `json:"address"`
			LocationPreference *storage.LocationPreference `json:"location_preference"`
		}
		if !body(c, &q) {
			return
		}
		v, err := access(c, m).AddDevice(q.PublicKey, q.GroupID, q.Address, q.Name, q.LocationPreference)
		if err != nil {
			failure(c, err)
			return
		}
		c.JSON(201, v)
	})
	r.GET("/devices/:id", func(c *gin.Context) {
		items, err := access(c, m).Devices()
		if err != nil {
			failure(c, err)
			return
		}
		for _, d := range items {
			if d.ID == c.Param("id") {
				c.JSON(200, d)
				return
			}
		}
		missing(c)
	})
	r.PATCH("/devices/:id", func(c *gin.Context) {
		var q struct {
			Name               *string                     `json:"name"`
			LocationPreference *storage.LocationPreference `json:"location_preference"`
		}
		if !body(c, &q) {
			return
		}
		if err := access(c, m).UpdateDevice(c.Param("id"), q.Name, q.LocationPreference); err != nil {
			failure(c, err)
			return
		}
		c.Status(204)
	})
	r.DELETE("/devices/:id", func(c *gin.Context) {
		if err := access(c, m).RevokeDevice(c.Param("id")); err != nil {
			failure(c, err)
			return
		}
		c.Status(204)
	})
	r.POST("/devices/:id/group", func(c *gin.Context) {
		var q struct {
			GroupID string `json:"group_id"`
		}
		if !body(c, &q) {
			return
		}
		v, err := access(c, m).MoveDevice(c.Param("id"), q.GroupID)
		if err != nil {
			failure(c, err)
			return
		}
		accepted(c, v)
	})
	r.POST("/devices/:id/connect", func(c *gin.Context) {
		var q struct {
			Country  string `json:"country"`
			Hostname string `json:"hostname"`
		}
		if !body(c, &q) {
			return
		}
		v, err := access(c, m).ConnectDevice(c.Param("id"), q.Country, q.Hostname)
		if err != nil {
			failure(c, err)
			return
		}
		accepted(c, v)
	})
	r.POST("/devices/:id/disconnect", func(c *gin.Context) {
		v, err := access(c, m).DisconnectDevice(c.Param("id"))
		if err != nil {
			failure(c, err)
			return
		}
		accepted(c, v)
	})
	r.GET("/operations", func(c *gin.Context) {
		v, err := access(c, m).Operations()
		if err != nil {
			failure(c, err)
			return
		}
		c.JSON(200, v)
	})
	r.GET("/operations/:id", func(c *gin.Context) {
		items, err := access(c, m).Operations()
		if err != nil {
			failure(c, err)
			return
		}
		for _, v := range items {
			if v.ID == c.Param("id") {
				c.JSON(200, v)
				return
			}
		}
		missing(c)
	})
	r.POST("/groups/:id/claim", func(c *gin.Context) {
		v, err := access(c, m).Claim(c.Param("id"), c.Query("force") == "true")
		if err != nil {
			failure(c, err)
			return
		}
		c.JSON(200, v)
	})
	r.GET("/admin/settings", func(c *gin.Context) {
		v, err := access(c, m).Settings()
		if err != nil {
			failure(c, err)
			return
		}
		c.JSON(200, v)
	})
	r.PATCH("/admin/settings", func(c *gin.Context) {
		var q struct {
			Cleanup  *string `json:"cleanup_timeout"`
			Endpoint *string `json:"public_endpoint"`
		}
		if !body(c, &q) {
			return
		}
		v, err := access(c, m).UpdateSettings(q.Cleanup, q.Endpoint)
		if err != nil {
			failure(c, err)
			return
		}
		c.JSON(200, v)
	})
	r.GET("/admin/usage", func(c *gin.Context) {
		days := 30
		if raw := c.Query("days"); raw != "" {
			n, e := strconv.Atoi(raw)
			if e != nil {
				failure(c, &control.Error{Code: 400, Message: "invalid days"})
				return
			}
			days = n
		}
		v, err := access(c, m).StatisticsFor(c.Query("user_id"), c.Query("group_id"), c.Query("device_id"), days)
		if err != nil {
			failure(c, err)
			return
		}
		c.JSON(200, v)
	})
	r.GET("/admin/device-sessions", func(c *gin.Context) {
		days, err := strconv.Atoi(c.DefaultQuery("days", "30"))
		if err != nil {
			failure(c, &control.Error{Code: 400, Message: "invalid days"})
			return
		}
		sessions, err := access(c, m).DeviceSessions(c.Query("user_id"), c.Query("group_id"), c.Query("device_id"), days)
		if err != nil {
			failure(c, err)
			return
		}
		c.JSON(200, sessions)
	})
	legacyRoutes(r, m)
	return r
}
func accepted(c *gin.Context, o storage.Operation) {
	c.Header("Location", "/api/v1/operations/"+o.ID)
	c.JSON(202, o)
}
