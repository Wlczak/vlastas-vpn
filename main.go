package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/Wlczak/vlastas-vpn/api"
	"github.com/Wlczak/vlastas-vpn/auth"
	"github.com/Wlczak/vlastas-vpn/control"
	"github.com/Wlczak/vlastas-vpn/routing"
	"github.com/Wlczak/vlastas-vpn/state"
	"github.com/Wlczak/vlastas-vpn/storage"
	"github.com/Wlczak/vlastas-vpn/vpn"
	"github.com/joho/godotenv"
)

func main() {
	if len(os.Args) > 1 {
		if os.Args[1] != "bootstrap-admin" || len(os.Args) != 2 {
			log.Fatal("usage: vlastas-vpn [bootstrap-admin]")
		}
		if err := bootstrap(); err != nil {
			log.Fatal(err)
		}
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx); err != nil {
		log.Fatal(err)
	}
}
func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
func initialize(db *storage.Store, key string, port uint16) (string, error) {
	s, err := db.Load()
	if err != nil {
		return "", err
	}
	if s.Settings == nil {
		s.Settings = map[string]string{}
	}
	saved := s.Settings["down_private_key"]
	if saved != "" {
		if key != "" && key != saved {
			return "", fmt.Errorf("DOWN_PRIVATE_KEY differs from persisted listener key")
		}
		key = saved
	} else if key == "" {
		key, err = routing.GenerateKey()
		if err != nil {
			return "", err
		}
	}
	if vpn.ValidateKey(key) != nil {
		return "", fmt.Errorf("invalid DOWN_PRIVATE_KEY")
	}
	s.Settings["down_private_key"] = key
	s.Settings["listen_port"] = strconv.Itoa(int(port))
	s.Settings["api_address"] = env("VVPN_API_ADDR", "127.0.0.1:8080")
	s.Settings["database_path"] = env("VVPN_DB_PATH", filepath.Join("data", "state.db"))
	if err = db.Save(s); err != nil {
		return "", err
	}
	return key, nil
}
func run(ctx context.Context) (runErr error) {
	if err := godotenv.Load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	port, err := strconv.ParseUint(env("VVPN_WG_PORT", "51821"), 10, 16)
	if err != nil || port == 0 {
		return fmt.Errorf("VVPN_WG_PORT must be 1..65535")
	}
	if os.Getenv("VVPN_ALLOW_INSECURE_HTTP") == "true" {
		host, _, e := net.SplitHostPort(env("VVPN_API_ADDR", "127.0.0.1:8080"))
		ip := net.ParseIP(host)
		if e != nil || (host != "localhost" && (ip == nil || !ip.IsLoopback())) {
			return fmt.Errorf("insecure HTTP requires a loopback API listener")
		}
	}
	db, err := storage.Open(env("VVPN_DB_PATH", filepath.Join("data", "state.db")))
	if err != nil {
		return err
	}
	defer func() {
		if err := db.Close(); err != nil {
			runErr = errors.Join(runErr, fmt.Errorf("close database: %w", err))
		}
	}()
	key, err := initialize(db, os.Getenv("DOWN_PRIVATE_KEY"), uint16(port))
	if err != nil {
		return err
	}
	d := routing.New()
	defer func() { _ = d.Close() }()
	listener, err := routing.Listen(d, key, uint16(port))
	if err != nil {
		return fmt.Errorf("start shared WireGuard listener: %w", err)
	}
	defer listener.Close()
	catalog := state.NewCatalog(nil, "")
	_ = catalog.Refresh(ctx)
	accounts := auth.New(db.Database())
	m, err := control.New(db, catalog, d, listener, nil, accounts)
	if err != nil {
		return err
	}
	defer m.Close()
	m.Tick()
	workers, cancelWorkers := context.WithCancel(ctx)
	defer cancelWorkers()
	catalogDone := make(chan struct{})
	go func() { defer close(catalogDone); catalog.Run(workers) }()
	tickDone := make(chan struct{})
	go func() {
		defer close(tickDone)
		maintenance := time.NewTicker(15 * time.Second)
		defer maintenance.Stop()
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-workers.Done():
				return
			case <-ticker.C:
				m.Tick()
			case <-maintenance.C:
				if err := m.Maintenance(); err != nil {
					log.Printf("maintenance: %v", err)
				}
			}
		}
	}()
	server := &http.Server{Addr: env("VVPN_API_ADDR", "127.0.0.1:8080"), Handler: SetupRouter(m, accounts, api.AuthOptions{SecureCookies: os.Getenv("VVPN_ALLOW_INSECURE_HTTP") != "true", PublicOrigin: os.Getenv("VVPN_PUBLIC_ORIGIN")}), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	serverErr := make(chan error, 1)
	go func() { serverErr <- server.ListenAndServe() }()
	log.Printf("management API listening on %s; WireGuard UDP port %d", server.Addr, port)
	var result error
	select {
	case <-ctx.Done():
	case result = <-serverErr:
		if errors.Is(result, http.ErrServerClosed) {
			result = nil
		}
	}
	m.BeginShutdown()
	cancelWorkers()
	<-tickDone
	deadline := time.NewTimer(30 * time.Second)
	poll := time.NewTicker(100 * time.Millisecond)
drain:
	for !m.Drained() {
		select {
		case <-deadline.C:
			break drain
		case <-poll.C:
		}
	}
	deadline.Stop()
	poll.Stop()
	if err := m.SampleActivity(); err != nil {
		result = errors.Join(result, fmt.Errorf("save peer activity: %w", err))
	}
	m.Close()
	listener.Close()
	if err := m.FlushUsage(); err != nil {
		result = errors.Join(result, fmt.Errorf("flush usage: %w", err))
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdown); err != nil {
		_ = server.Close()
		if result == nil {
			result = err
		}
	}
	<-catalogDone
	return result
}

func bootstrap() (result error) {
	if err := godotenv.Load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	db, err := storage.Open(env("VVPN_DB_PATH", filepath.Join("data", "state.db")))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, db.Close()) }()
	invite, err := auth.New(db.Database()).Bootstrap()
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(invite)
}
