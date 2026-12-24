//go:build !connect2

package connectcmd

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

// fakeDaemon is hsulabd's local API: it records the mount toggles it was asked for.
type fakeDaemon struct {
	mu      sync.Mutex
	toggles []localapi.ConnectServiceToggle
}

func (d *fakeDaemon) start(t *testing.T) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/connect/service", func(w http.ResponseWriter, r *http.Request) {
		var body localapi.ConnectServiceToggle
		_ = json.NewDecoder(r.Body).Decode(&body)
		d.mu.Lock()
		d.toggles = append(d.toggles, body)
		d.mu.Unlock()
		writeJSON(w, map[string]bool{"ok": true})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	prev := newDaemon
	newDaemon = func() *localapi.Client {
		return &localapi.Client{HTTP: &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			},
		}}}
	}
	t.Cleanup(func() { newDaemon = prev })
}

// service mount and unmount ask hsulabd and Connect for exactly one change each.
func TestServiceMountAndUnmount(t *testing.T) {
	for _, tc := range []struct {
		args  []string
		state string
		port  int
	}{
		{[]string{"service", "mount", "jupyter.gpu1", "--port", "18888"}, "mounted", 18888},
		{[]string{"service", "unmount", "jupyter.gpu1"}, "unmounted", 0},
	} {
		c := &fakeConnect{}
		env := testEnv(t, c)
		d := &fakeDaemon{}
		d.start(t)
		if err := env.Run(NewCmd, tc.args...); err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		if len(d.toggles) != 1 || d.toggles[0].LocalPort != tc.port || d.toggles[0].Enabled != (tc.state == "mounted") {
			t.Fatalf("%v: daemon got %+v", tc.args, d.toggles)
		}
		if len(c.mounts) != 1 {
			t.Fatalf("%v: Connect got %v", tc.args, c.mounts)
		}
		if !strings.Contains(env.Out.String(), `"state":"`+tc.state+`"`) && !strings.Contains(env.Out.String(), `"state": "`+tc.state+`"`) {
			t.Fatalf("%v: %s", tc.args, env.Out)
		}
	}
}

// hsulab connect is the only surface: the old names are gone, and every machine and SSH command lives under it.
func TestConnectIsTheOnlySurface(t *testing.T) {
	connect := NewCmd(&cmdutil.Factory{})
	for _, gone := range [][]string{{"list"}, {"on"}, {"off"}} {
		if c, _, err := connect.Find(gone); err == nil && c != connect {
			t.Errorf("connect %v still exists", gone)
		}
	}
	for _, path := range [][]string{
		{"machine", "list"},
		{"machine", "show"},
		{"machine", "add"},
		{"machine", "remove"},
		{"machine", "rename"},
		{"machine", "join-token"},
		{"machine", "accounts"},
		{"machine", "reset-lock"},
		{"machine", "requests"},
		{"machine", "service", "add"},
		{"machine", "admins"},
		{"machine", "handover"},
		{"service", "list"},
		{"service", "mount"},
		{"service", "unmount"},
		{"open"},
		{"smb", "setup"},
		{"smb", "status"},
		{"smb", "uninstall"},
		{"ssh", "setup"},
		{"ssh", "status"},
		{"ssh", "uninstall"},
		{"ssh", "proxy"},
		{"ssh", "cert"},
		{"ssh", "principals"},
		{"doctor"},
		{"status"},
		{"port"},
		{"sync"},
		{"trust"},
	} {
		if c, _, err := connect.Find(path); err != nil || c == connect || c.Name() != path[len(path)-1] {
			t.Errorf("connect %v: %v", path, err)
		}
	}
	if c, _, _ := connect.Find([]string{"machine", "add"}); c.Flags().Lookup("kind").DefValue != "PERSONAL" {
		t.Fatal("connect machine add must default to PERSONAL")
	}
}

// Shell completion offers the groups and not the removed names.
func TestCompletionOffersTheGroups(t *testing.T) {
	complete := func(args ...string) string {
		root := &cobra.Command{Use: "hsulab"}
		root.AddCommand(NewCmd(&cmdutil.Factory{}))
		var out strings.Builder
		root.SetOut(&out)
		root.SetArgs(append([]string{cobra.ShellCompRequestCmd}, args...))
		if err := root.Execute(); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	got := complete("connect", "")
	for _, want := range []string{"machine\t", "service\t", "ssh\t", "doctor\t"} {
		if !strings.Contains(got, want) {
			t.Errorf("connect completion lacks %q:\n%s", want, got)
		}
	}
	for _, gone := range []string{"list\t", "on\t", "off\t"} {
		if strings.Contains(got, "\n"+gone) || strings.HasPrefix(got, gone) {
			t.Errorf("connect completion still offers %q", gone)
		}
	}
	if got := complete("connect", "service", ""); !strings.Contains(got, "mount\t") || !strings.Contains(got, "unmount\t") {
		t.Errorf("service completion:\n%s", got)
	}
	if got := complete("connect", "ssh", ""); !strings.Contains(got, "setup\t") || strings.Contains(got, "principals\t") {
		t.Errorf("ssh completion (hidden helpers stay hidden):\n%s", got)
	}
}
