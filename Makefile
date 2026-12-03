.DEFAULT_GOAL := help

GO ?= go
BIN ?= bin/vlastas-vpn

.PHONY: help build dev prod run bootstrap-admin

help:
	@echo "make dev             Build and launch with local HTTP sessions (loopback only)"
	@echo "make prod            Build and launch with secure sessions (HTTPS proxy required)"
	@echo "make run             Alias for prod"
	@echo "make bootstrap-admin Build and create the first administrator invitation"
	@echo "make build           Build $(BIN)"

build:
	@mkdir -p "$(dir $(BIN))"
	$(GO) build -o "$(BIN)" .

dev: build
	exec env GIN_MODE=debug VVPN_ALLOW_INSECURE_HTTP=true "$(abspath $(BIN))"

prod: build
	exec env GIN_MODE=release VVPN_ALLOW_INSECURE_HTTP=false "$(abspath $(BIN))"

run: prod

bootstrap-admin: build
	exec "$(abspath $(BIN))" bootstrap-admin
