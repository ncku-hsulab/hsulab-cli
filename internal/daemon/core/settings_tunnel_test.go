package core

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// Settings written before the tunnel existed get the production tunnel; a relay of one's own does not.
func TestSettingsFillTheTunnelForTheProductionRelayOnly(t *testing.T) {
	for _, tc := range []struct {
		name, file, want string
	}{
		{"missing file", "", DefaultRelay.TunnelURL},
		{"production without tunnel", `{"relay":{"host":"relay.hsulab.net","quicAddr":"relay.hsulab.net:443","tcpAddr":"relay.hsulab.net:443","wsUrl":"wss://relay.hsulab.net/v1/ws"}}`, DefaultRelay.TunnelURL},
		{"own relay", `{"relay":{"host":"relay.example","wsUrl":"wss://relay.example/v1/ws"}}`, ""},
		{"own tunnel", `{"relay":{"host":"relay.hsulab.net","tunnelUrl":"wss://t.example/v1/tunnel"}}`, "wss://t.example/v1/tunnel"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "settings.json")
			if tc.file != "" {
				if err := os.WriteFile(path, []byte(tc.file), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			st, err := OpenSettings(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := st.Get().Relay.TunnelURL; got != tc.want {
				t.Fatalf("tunnel = %q, want %q", got, tc.want)
			}
		})
	}
}

// Hello names the tunnel as its own transport, so the relay, Connect and Portal count it apart from ws.
func TestTransportEnumNamesTheTunnel(t *testing.T) {
	for kind, want := range map[transport.Kind]controlv1.Transport{
		transport.KindQUIC:     controlv1.Transport_TRANSPORT_QUIC,
		transport.KindTCP:      controlv1.Transport_TRANSPORT_TCP,
		transport.KindWS:       controlv1.Transport_TRANSPORT_WS,
		transport.KindWSTunnel: controlv1.Transport_TRANSPORT_WS_TUNNEL,
	} {
		if got := TransportEnum(kind); got != want {
			t.Errorf("%s: %v, want %v", kind, got, want)
		}
	}
}
