package route

import (
	"errors"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

func TestParseUpstream(t *testing.T) {
	for _, ok := range []string{"10.70.50.20:8080", "[fd00::1]:80", "grafana.monitoring.svc:80", "Aldine.aldine.SVC.cluster.local:3000"} {
		if _, _, err := parseUpstream(ok, "--upstream"); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"10.70.50.20", "grafana.monitoring.svc:0", "example.com:80", "grafana.svc:80", "a.b.c.svc:80", "-x.ns.svc:80"} {
		if _, _, err := parseUpstream(bad, "--upstream"); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	host, port, _ := parseUpstream("grafana.monitoring.svc:80", "--upstream")
	if host != "grafana.monitoring.svc" || port != 80 {
		t.Fatalf("%s %d", host, port)
	}
}

func TestExplainUpstreamError(t *testing.T) {
	notFound := explainUpstreamError(&clierr.Error{Exit: clierr.ExitUsage, Code: "service_not_found", Message: "x"}, "nope.ns.svc")
	var e *clierr.Error
	if !errors.As(notFound, &e) || !strings.Contains(e.Message, "Can't find the in-cluster Service nope.ns.svc") {
		t.Fatalf("service_not_found: %v", notFound)
	}
	notIP := explainUpstreamError(&clierr.Error{Exit: clierr.ExitInvalid, Code: "not_ip", Message: "x"}, "example.com")
	if !errors.As(notIP, &e) || !strings.Contains(e.Hint, "grafana.monitoring.svc") {
		t.Fatalf("not_ip: %v", notIP)
	}
}
