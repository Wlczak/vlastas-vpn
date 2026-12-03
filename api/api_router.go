// Package api exposes the local management API. Authentication/ACLs are a later
// stage; the application binds this API to loopback by default.
package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/Wlczak/vlastas-vpn/control"
	"github.com/Wlczak/vlastas-vpn/storage"
	"github.com/gin-gonic/gin"
)

func failure(c *gin.Context, err error) {
	var e *control.Error
	if errors.As(err, &e) {
		c.JSON(e.Code, gin.H{"error": gin.H{"message": e.Message}})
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
func SetupApiRouter(r *gin.RouterGroup, m *control.Manager) *gin.RouterGroup {
	r.GET("/server", func(c *gin.Context) { c.JSON(200, m.ServerInfo()) })
	r.GET("/locations", func(c *gin.Context) {
		v := m.Locations()
		if v.FetchedAt.IsZero() {
			c.JSON(503, v)
			return
		}
		c.JSON(200, v)
	})
	r.GET("/credentials", func(c *gin.Context) { c.JSON(200, m.Snapshot().Credentials) })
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
		v, err := m.CreateCredential(q.Name, q.PrivateKey, q.Address, q.Port)
		if err != nil {
			failure(c, err)
			return
		}
		c.JSON(201, v)
	})
	r.GET("/credentials/:id", func(c *gin.Context) {
		for _, v := range m.Snapshot().Credentials {
			if v.ID == c.Param("id") {
				c.JSON(200, v)
				return
			}
		}
		missing(c)
	})
	r.DELETE("/credentials/:id", func(c *gin.Context) {
		if err := m.DeleteCredential(c.Param("id")); err != nil {
			failure(c, err)
			return
		}
		c.Status(204)
	})
	r.GET("/groups", func(c *gin.Context) { c.JSON(200, m.Groups()) })
	r.POST("/groups", func(c *gin.Context) {
		var q struct {
			Name         string `json:"name"`
			CredentialID string `json:"credential_id"`
			Hostname     string `json:"hostname"`
		}
		if !body(c, &q) {
			return
		}
		g, o, err := m.CreateGroup(q.Name, q.CredentialID, q.Hostname)
		if err != nil {
			failure(c, err)
			return
		}
		c.Header("Location", "/api/v1/operations/"+o.ID)
		c.JSON(202, gin.H{"group": g, "operation": o})
	})
	r.GET("/groups/:id", func(c *gin.Context) {
		for _, g := range m.Groups() {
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
			o, err := m.GroupAction(c.Param("id"), kind, hostname)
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
	r.GET("/devices", func(c *gin.Context) { c.JSON(200, m.Snapshot().Devices) })
	r.POST("/devices", func(c *gin.Context) {
		var q struct {
			PublicKey string `json:"public_key"`
			GroupID   string `json:"group_id"`
			Address   string `json:"address"`
		}
		if !body(c, &q) {
			return
		}
		v, err := m.AddDevice(q.PublicKey, q.GroupID, q.Address)
		if err != nil {
			failure(c, err)
			return
		}
		c.JSON(201, v)
	})
	r.GET("/devices/:id", func(c *gin.Context) {
		for _, d := range m.Snapshot().Devices {
			if d.ID == c.Param("id") {
				c.JSON(200, d)
				return
			}
		}
		missing(c)
	})
	r.DELETE("/devices/:id", func(c *gin.Context) {
		if err := m.RevokeDevice(c.Param("id")); err != nil {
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
		v, err := m.MoveDevice(c.Param("id"), q.GroupID)
		if err != nil {
			failure(c, err)
			return
		}
		accepted(c, v)
	})
	r.GET("/operations", func(c *gin.Context) { c.JSON(200, m.Snapshot().Operations) })
	r.GET("/operations/:id", func(c *gin.Context) {
		for _, v := range m.Snapshot().Operations {
			if v.ID == c.Param("id") {
				c.JSON(200, v)
				return
			}
		}
		missing(c)
	})
	legacyRoutes(r, m)
	return r
}
func accepted(c *gin.Context, o storage.Operation) {
	c.Header("Location", "/api/v1/operations/"+o.ID)
	c.JSON(202, o)
}
