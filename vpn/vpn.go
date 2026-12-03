package vpn

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wlczak/vlastas-vpn/helpers"
	"github.com/Wlczak/vlastas-vpn/routertun"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

type VpnConfig struct {
	UpPrivateKey                  string
	UpPeerPublicKey               string
	UpEndpoint                    string
	UpAllowedIP                   string
	UpPersistentKeepaliveInterval string
	UpInterfaceIp                 string
	DownPrivateKey                string
	DownClientPublicKey           string
}

type VpnGateway struct {
	router     *routertun.Router
	upDevice   *device.Device
	downDevice *device.Device
	closeOnce  sync.Once
	workers    sync.WaitGroup
}

func StartVpn(config VpnConfig) (gateway *VpnGateway, resultErr error) {
	if err := validate(config); err != nil {
		return nil, err
	}
	for _, key := range []string{config.DownPrivateKey, config.DownClientPublicKey} {
		if err := ValidateKey(key); err != nil {
			return nil, err
		}
	}
	g := &VpnGateway{}
	defer func() {
		if resultErr != nil {
			g.Close()
		}
	}()
	upPrivateKey := helpers.Base64tohex(config.UpPrivateKey)
	upPeerPublicKey := helpers.Base64tohex(config.UpPeerPublicKey)
	upEndpoint := config.UpEndpoint
	upAllowedIP := config.UpAllowedIP
	upPersistentKeepaliveInterval := config.UpPersistentKeepaliveInterval
	upInterfaceIp := config.UpInterfaceIp

	upConfigString := fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=%s\npersistent_keepalive_interval=%s\n",
		upPrivateKey, upPeerPublicKey, upEndpoint, upAllowedIP, upPersistentKeepaliveInterval,
	)

	downPrivateKey := helpers.Base64tohex(config.DownPrivateKey)
	downClientPublicKey := helpers.Base64tohex(config.DownClientPublicKey)

	downConfigString := fmt.Sprintf(
		"private_key=%s\nlisten_port=51821\npublic_key=%s\nallowed_ip=10.1.0.2/32\n",
		downPrivateKey,
		downClientPublicKey,
	)
	router := routertun.New()
	g.router = router
	up, err := router.CreateInterface(1, netip.MustParseAddr(upInterfaceIp), 32, 1420, true)
	if err != nil {
		return nil, err
	}

	g.router.Up = up
	down, err := router.CreateInterface(2, netip.MustParseAddr("10.1.0.1"), 24, 1420, false)
	if err != nil {
		return nil, err
	}

	g.router.Down = down
	if err := router.EnableForwarding(); err != nil {
		return nil, err
	}
	if err := router.EnableNAT(netip.MustParsePrefix("10.1.0.0/24"), netip.MustParseAddr(upInterfaceIp)); err != nil {
		return nil, err
	}
	router.Up, router.Down = up, down
	upDev := device.NewDevice(
		up.TUN,
		conn.NewDefaultBind(),
		device.NewLogger(device.LogLevelVerbose, ""),
	)

	downDev := device.NewDevice(
		down.TUN,
		conn.NewDefaultBind(),
		device.NewLogger(device.LogLevelVerbose, ""),
	)

	g.upDevice, g.downDevice = upDev, downDev
	err = upDev.IpcSet(upConfigString)
	if err != nil {
		return nil, err
	}

	if err := upDev.Up(); err != nil {
		return nil, err
	}

	if err := downDev.IpcSet(downConfigString); err != nil {
		return nil, err
	}

	if err := downDev.Up(); err != nil {
		return nil, err
	}
	return g, nil
}

// ValidateKey validates a base64-encoded WireGuard key without logging it.
func ValidateKey(key string) error {
	b, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(b) != 32 || base64.StdEncoding.EncodeToString(b) != key {
		return fmt.Errorf("WireGuard key must encode 32 bytes")
	}
	var nonzero byte
	for _, v := range b {
		nonzero |= v
	}
	if nonzero == 0 {
		return fmt.Errorf("zero WireGuard key")
	}
	return nil
}
func validate(c VpnConfig) error {
	for _, key := range []string{c.UpPrivateKey, c.UpPeerPublicKey} {
		if err := ValidateKey(key); err != nil {
			return err
		}
	}
	ip, err := netip.ParseAddr(c.UpInterfaceIp)
	if err != nil || !ip.Is4() {
		return fmt.Errorf("upstream address must be IPv4")
	}
	ep, err := netip.ParseAddrPort(c.UpEndpoint)
	if err != nil || !ep.Addr().Is4() || ep.Port() == 0 {
		return fmt.Errorf("endpoint must be an IPv4 address and port")
	}
	if _, err := netip.ParsePrefix(c.UpAllowedIP); err != nil {
		return fmt.Errorf("invalid allowed IP prefix")
	}
	return nil
}

// PacketGateway is one isolated upstream and its existing forwarding/NAT stack.
type PacketGateway interface {
	Send([]byte) error
	Close()
}

// StartGroup reuses the established stack setup, replacing only downstream
// WireGuard encryption with a virtual interface supplied by the shared listener.
func StartGroup(c VpnConfig, receive func([]byte)) (gateway PacketGateway, resultErr error) {
	if err := validate(c); err != nil {
		return nil, err
	}
	g := &VpnGateway{router: routertun.New()}
	defer func() {
		if resultErr != nil {
			g.Close()
		}
	}()
	ip := netip.MustParseAddr(c.UpInterfaceIp)
	up, err := g.router.CreateInterface(1, ip, 32, 1420, true)
	if err != nil {
		return nil, err
	}
	g.router.Up = up
	down, err := g.router.CreateInterface(2, netip.MustParseAddr("10.1.0.1"), 24, 1420, false)
	if err != nil {
		return nil, err
	}
	g.router.Down = down
	if err := g.router.EnableForwarding(); err != nil {
		return nil, err
	}
	if err := g.router.EnableNAT(netip.MustParsePrefix("10.1.0.0/24"), ip); err != nil {
		return nil, err
	}
	g.upDevice = device.NewDevice(up.TUN, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, ""))
	cfg := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=%s\npersistent_keepalive_interval=%s\n", helpers.Base64tohex(c.UpPrivateKey), helpers.Base64tohex(c.UpPeerPublicKey), c.UpEndpoint, c.UpAllowedIP, c.UpPersistentKeepaliveInterval)
	if err := g.upDevice.IpcSet(cfg); err != nil {
		return nil, err
	}
	if err := g.upDevice.Up(); err != nil {
		return nil, err
	}
	g.workers.Add(1)
	go func() {
		defer g.workers.Done()
		b := make([]byte, 65535)
		sizes := make([]int, 1)
		for {
			n, err := down.TUN.Read([][]byte{b}, sizes, 0)
			if err != nil {
				return
			}
			if n > 0 {
				receive(append([]byte(nil), b[:sizes[0]]...))
			}
		}
	}()
	return g, nil
}
func (g *VpnGateway) Send(p []byte) error {
	if g.router == nil || g.router.Down == nil {
		return io.ErrClosedPipe
	}
	_, err := g.router.Down.TUN.Write([][]byte{p}, 0)
	return err
}
func (g *VpnGateway) Close() {
	g.closeOnce.Do(func() {
		if g.upDevice != nil {
			g.upDevice.Close()
		}
		if g.downDevice != nil {
			g.downDevice.Close()
		}
		if g.router != nil {
			if g.router.Down != nil {
				_ = g.router.Down.TUN.Close()
			}
			if g.router.Up != nil {
				_ = g.router.Up.TUN.Close()
			}
			g.router.Close()
		}
		g.workers.Wait()
	})
}

// UpstreamStats contains only non-secret counters from the upstream device.
type UpstreamStats struct {
	LastHandshake *time.Time `json:"last_handshake,omitempty"`
	ReceiveBytes  uint64     `json:"receive_bytes"`
	TransmitBytes uint64     `json:"transmit_bytes"`
}

func (g *VpnGateway) Stats() (UpstreamStats, error) {
	var out UpstreamStats
	if g.upDevice == nil {
		return out, io.ErrClosedPipe
	}
	raw, err := g.upDevice.IpcGet()
	if err != nil {
		return out, err
	}
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "last_handshake_time_sec":
			sec, _ := strconv.ParseInt(v, 10, 64)
			if sec > 0 {
				at := time.Unix(sec, 0)
				out.LastHandshake = &at
			}
		case "rx_bytes":
			out.ReceiveBytes, _ = strconv.ParseUint(v, 10, 64)
		case "tx_bytes":
			out.TransmitBytes, _ = strconv.ParseUint(v, 10, 64)
		}
	}
	return out, nil
}
