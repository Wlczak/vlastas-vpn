package routing

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"github.com/Wlczak/vlastas-vpn/helpers"
	"github.com/Wlczak/vlastas-vpn/vpn"
	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Peers interface {
	AddPeer(string, string) error
	RemovePeer(string) error
}
type Listener struct {
	dev  *device.Device
	once sync.Once
}

func GenerateKey() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b[:]), nil
}
func PublicKey(key string) (string, error) {
	if err := vpn.ValidateKey(key); err != nil {
		return "", err
	}
	b, _ := base64.StdEncoding.DecodeString(key)
	pub, err := curve25519.X25519(b, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}
func Listen(d *Dispatcher, key string, port uint16) (*Listener, error) {
	if err := vpn.ValidateKey(key); err != nil {
		return nil, err
	}
	l := &Listener{dev: device.NewDevice(d, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, ""))}
	if err := l.dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\n", helpers.Base64tohex(key), port)); err != nil {
		l.Close()
		return nil, err
	}
	if err := l.dev.Up(); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}
func (l *Listener) AddPeer(key, ip string) error {
	if err := vpn.ValidateKey(key); err != nil {
		return err
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() {
		return fmt.Errorf("invalid client IPv4")
	}
	return l.dev.IpcSet(fmt.Sprintf("public_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s/32\n", helpers.Base64tohex(key), addr))
}
func (l *Listener) RemovePeer(key string) error {
	if err := vpn.ValidateKey(key); err != nil {
		return err
	}
	return l.dev.IpcSet(fmt.Sprintf("public_key=%s\nremove=true\n", helpers.Base64tohex(key)))
}
func (l *Listener) Close() { l.once.Do(func() { l.dev.Close() }) }

type PeerStats struct {
	PublicKey                   string
	LastHandshake               time.Time
	ReceiveBytes, TransmitBytes uint64
}

// PeerStats parses only public metadata; private IPC fields are never returned.
func (l *Listener) PeerStats() ([]PeerStats, error) {
	raw, err := l.dev.IpcGet()
	if err != nil {
		return nil, err
	}
	out := []PeerStats{}
	var p *PeerStats
	for _, line := range strings.Split(raw, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if key == "public_key" {
			b, e := hex.DecodeString(value)
			if e != nil || len(b) != 32 {
				p = nil
				continue
			}
			out = append(out, PeerStats{PublicKey: base64.StdEncoding.EncodeToString(b)})
			p = &out[len(out)-1]
			continue
		}
		if p == nil {
			continue
		}
		switch key {
		case "last_handshake_time_sec":
			sec, _ := strconv.ParseInt(value, 10, 64)
			if sec > 0 {
				p.LastHandshake = time.Unix(sec, 0)
			}
		case "rx_bytes":
			p.ReceiveBytes, _ = strconv.ParseUint(value, 10, 64)
		case "tx_bytes":
			p.TransmitBytes, _ = strconv.ParseUint(value, 10, 64)
		}
	}
	return out, nil
}
