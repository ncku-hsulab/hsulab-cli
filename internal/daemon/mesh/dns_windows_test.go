//go:build connect2 && windows

package mesh

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestMeshDNSWindowsInterface(t *testing.T) {
	if WindowsDNS(t.Context(), "Ethernet", nil) == nil {
		t.Fatal("accepted a non-Mesh adapter")
	}
}

// Exercise the real Windows client and policy store only on disposable hosted runners.
func TestMeshDNSWindowsNRPT(t *testing.T) {
	if os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("requires an isolated GitHub-hosted Windows runner")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Second)
	defer cancel()
	check := func(script string) {
		t.Helper()
		if err := runDNSCommand(ctx, "$ErrorActionPreference = 'Stop'\n"+script); err != nil {
			t.Fatal(err)
		}
	}
	const absent = "if (Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains '.hsulab.internal' }) { exit 1 }"
	check(absent)
	t.Cleanup(func() {
		if err := CleanupWindowsDNS(context.Background()); err != nil {
			t.Error(err)
		}
	})
	check("Add-DnsClientNrptRule -Namespace '.conflict.hsulab.internal' -NameServers '127.77.0.54' -DisplayName 'Connect CI foreign rule'")
	if err := runNRPT(ctx, "$install = $true"); err == nil || !strings.Contains(err.Error(), "existing DNS policy") {
		t.Fatalf("overlapping policy was not respected: %v", err)
	}
	check(absent)
	check(`$other = Get-DnsClientNrptRule | Where-Object { $_.DisplayName -eq 'Connect CI foreign rule' }
if (!$other) {exit 1}
Remove-DnsClientNrptRule -Name $other.Name -Force`)

	// Simulate a service interrupted before its cleanup.
	if err := runNRPT(ctx, "$install = $true"); err != nil {
		t.Fatal("register:", err)
	}
	if err := CleanupWindowsDNS(ctx); err != nil {
		t.Fatal("recover:", err)
	}
	check(absent)

	ips := map[string]netip.Addr{
		"gpu-test":   netip.MustParseAddr("10.77.254.250"),
		"files-test": netip.MustParseAddr("10.77.254.251"),
	}
	done := make(chan error, 1)
	go func() {
		done <- WindowsDNS(ctx, windowsTunnelName, func(label string) netip.Addr { return ips[label] })
	}()
	for name, want := range ips {
		limit := time.Now().Add(20 * time.Second)
		for {
			select {
			case err := <-done:
				t.Fatalf("DNS exited early: %v", err)
			case <-time.After(500 * time.Millisecond):
			}
			found, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", name+".hsulab.internal.")
			if err == nil && len(found) == 1 && found[0].Unmap() == want {
				break
			}
			if time.Now().After(limit) {
				t.Fatalf("%s: %v, %v", name, found, err)
			}
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal("stop:", err)
	}
	if err := runDNSCommand(t.Context(), absent); err != nil {
		t.Fatal("rule left after stop:", err)
	}
}
