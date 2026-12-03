package state

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/Wlczak/vlastas-vpn/vpn"
)

const RelayURL = "https://api.mullvad.net/www/relays/all"

type CatalogView struct {
	Locations []MullvadServerLocation `json:"locations"`
	FetchedAt time.Time               `json:"fetched_at"`
	Stale     bool                    `json:"stale"`
	Error     string                  `json:"error,omitempty"`
}
type Catalog struct {
	mu        sync.RWMutex
	refreshMu sync.Mutex
	client    *http.Client
	url       string
	view      CatalogView
	now       func() time.Time
}

func NewCatalog(client *http.Client, url string) *Catalog {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	if url == "" {
		url = RelayURL
	}
	return &Catalog{client: client, url: url, now: time.Now}
}
func (c *Catalog) View() CatalogView {
	c.mu.RLock()
	defer c.mu.RUnlock()
	v := c.view
	v.Locations = append([]MullvadServerLocation{}, v.Locations...)
	v.Stale = v.FetchedAt.IsZero() || c.now().Sub(v.FetchedAt) > 5*time.Minute || v.Error != ""
	return v
}
func (c *Catalog) Resolve(host string) (MullvadServerLocation, error) {
	v := c.View()
	for _, l := range v.Locations {
		if l.Hostname == host {
			return l, nil
		}
	}
	if v.FetchedAt.IsZero() {
		return MullvadServerLocation{}, fmt.Errorf("relay catalog unavailable")
	}
	return MullvadServerLocation{}, fmt.Errorf("active IPv4 WireGuard relay not found")
}
func (c *Catalog) Refresh(ctx context.Context) (err error) {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	defer func() {
		if err != nil {
			c.mu.Lock()
			c.view.Error = err.Error()
			c.mu.Unlock()
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("relay request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("relay HTTP status %d", resp.StatusCode)
	}
	const limit = 8 << 20
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return err
	}
	if len(b) > limit {
		return fmt.Errorf("relay response too large")
	}
	var list []MullvadServerLocation
	if err = json.Unmarshal(b, &list); err != nil {
		return fmt.Errorf("invalid relay response")
	}
	valid := make([]MullvadServerLocation, 0, len(list))
	seen := map[string]bool{}
	for _, l := range list {
		ip, e := netip.ParseAddr(l.IPv4AddrIn)
		if !l.Active || l.Type != "wireguard" || l.Hostname == "" || e != nil || !ip.Is4() || vpn.ValidateKey(l.Pubkey) != nil || seen[l.Hostname] {
			continue
		}
		seen[l.Hostname] = true
		valid = append(valid, l)
	}
	if len(valid) == 0 {
		return fmt.Errorf("no eligible WireGuard relays")
	}
	sort.Slice(valid, func(i, j int) bool { return valid[i].Hostname < valid[j].Hostname })
	c.mu.Lock()
	c.view = CatalogView{Locations: valid, FetchedAt: c.now()}
	c.mu.Unlock()
	return nil
}
func (c *Catalog) Run(ctx context.Context) {
	_ = c.Refresh(ctx)
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = c.Refresh(ctx)
		}
	}
}
