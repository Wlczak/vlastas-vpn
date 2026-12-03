package vpn

import (
	"encoding/base64"
	"testing"
)

func TestInvalidConfigDoesNotPanic(t *testing.T) {
	for _, c := range []VpnConfig{{}, {UpPrivateKey: "bad"}} {
		if _, err := StartGroup(c, func([]byte) {}); err == nil {
			t.Fatal("accepted invalid config")
		}
		if _, err := StartVpn(c); err == nil {
			t.Fatal("accepted invalid config")
		}
	}
}
func TestKeyValidation(t *testing.T) {
	if ValidateKey(base64.StdEncoding.EncodeToString(make([]byte, 32))) == nil {
		t.Fatal("accepted zero key")
	}
	b := make([]byte, 32)
	b[0] = 1
	if err := ValidateKey(base64.StdEncoding.EncodeToString(b)); err != nil {
		t.Fatal(err)
	}
}
func TestEmptyGatewayClose(t *testing.T) { g := &VpnGateway{}; g.Close(); g.Close() }
