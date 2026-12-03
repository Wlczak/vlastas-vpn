package api

import (
	"github.com/Wlczak/vlastas-vpn/control"
	"github.com/gin-gonic/gin"
)

func legacyGroup(c *gin.Context, m *control.Manager, id string) (control.GroupStatus, bool) {
	groups, err := access(c, m).Groups()
	if err != nil {
		failure(c, err)
		return control.GroupStatus{}, false
	}
	if id == "" {
		if len(groups) != 1 {
			failure(c, &control.Error{Code: 400, Message: "group_id is required unless exactly one group exists"})
			return control.GroupStatus{}, false
		}
		return groups[0], true
	}
	for _, g := range groups {
		if g.ID == id {
			return g, true
		}
	}
	missing(c)
	return control.GroupStatus{}, false
}
func legacyRoutes(r *gin.RouterGroup, m *control.Manager) {
	r.GET("/getLocationList", func(c *gin.Context) {
		v, err := access(c, m).Locations()
		if err != nil {
			failure(c, err)
			return
		}
		if v.FetchedAt.IsZero() {
			failure(c, &control.Error{Code: 503, Message: "relay catalog unavailable"})
			return
		}
		c.JSON(200, v.Locations)
	})
	r.GET("/getCurrentLocation", func(c *gin.Context) {
		g, ok := legacyGroup(c, m, c.Query("group_id"))
		if !ok {
			return
		}
		if g.AppliedLocation == "" {
			failure(c, &control.Error{Code: 409, Message: "group has no applied location"})
			return
		}
		var location any = gin.H{"hostname": g.AppliedLocation}
		v, err := access(c, m).Locations()
		if err != nil {
			failure(c, err)
			return
		}
		for _, l := range v.Locations {
			if l.Hostname == g.AppliedLocation {
				location = l
				break
			}
		}
		c.JSON(200, gin.H{"Location": location})
	})
	r.POST("/setLocation", func(c *gin.Context) {
		var q struct {
			GroupID          string `json:"group_id"`
			Hostname         string `json:"location_hostname"`
			LocationHostname string `json:"LocationHostname"`
		}
		if !body(c, &q) {
			return
		}
		if q.GroupID == "" {
			q.GroupID = c.Query("group_id")
		}
		g, ok := legacyGroup(c, m, q.GroupID)
		if !ok {
			return
		}
		if q.Hostname == "" {
			q.Hostname = q.LocationHostname
		}
		o, err := access(c, m).GroupAction(g.ID, "location", q.Hostname, false)
		if err != nil {
			failure(c, err)
			return
		}
		accepted(c, o)
	})
}
