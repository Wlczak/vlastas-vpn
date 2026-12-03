package main

import (
	"github.com/Wlczak/vlastas-vpn/api"
	"github.com/Wlczak/vlastas-vpn/control"
	"github.com/gin-gonic/gin"
)

func SetupRouter(m *control.Manager) *gin.Engine {
	r := gin.New()
	r.Use(gin.Recovery())
	api.SetupApiRouter(r.Group("/api/v1"), m)
	r.NoRoute(func(c *gin.Context) { c.JSON(404, gin.H{"error": gin.H{"message": "resource not found"}}) })
	return r
}
