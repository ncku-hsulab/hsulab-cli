package route

import (
	"encoding/json"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
)

func refusedProbe(t *testing.T, hint string) *portal.GatewayProbe {
	t.Helper()
	h := "null"
	if hint != "" {
		h, _ = func() (string, error) { b, err := json.Marshal(hint); return string(b), err }()
	}
	p := &portal.GatewayProbe{}
	raw := `{"id":"6a7d0b8e-6f6e-4b8a-9b63-0f0c2b8f6a99","status":"done","hint":` + h + `,
		"target":{"host":"x.ns.svc.cluster.local","insecure":false,"path":"/","port":80,"scheme":"http","websocket":false},
		"results":[{"gatewayId":"g","gatewayName":"g","tcp":"refused","http":null,"tls":null,"websocket":null,"latencyMs":null}]}`
	if err := json.Unmarshal([]byte(raw), p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestProbeHintPrefersThePortals(t *testing.T) {
	own := probeHint(refusedProbe(t, ""))
	portals := "叢集內服務只允許入口連入時，測試會被拒絕；路由本身可能正常"
	if got := probeHint(refusedProbe(t, portals)); got != portals {
		t.Fatalf("the Portal's hint must win: %q", got)
	}
	if got := probeHint(refusedProbe(t, "  ")); got != own || own == "" {
		t.Fatalf("an empty hint falls back to ours: %q (own %q)", got, own)
	}
}
