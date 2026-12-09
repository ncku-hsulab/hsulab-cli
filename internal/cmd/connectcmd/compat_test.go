package connectcmd

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/machinecmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

// The golden files under testdata/v0.1.29 were written by these tests against the v0.1.29 code, before the
// `connect` aliases and the doctor existed. They pin the JSON and exit codes of the old commands: a change
// that alters them fails here. Regenerate only for an intended, documented contract change:
//
//	go test ./internal/cmd/connectcmd -run TestCompat -update
var update = flag.Bool("update", false, "rewrite the v0.1.29 golden files")

const (
	gpu1ID  = "6f1c2d3e-4a5b-4c6d-8e7f-0a1b2c3d4e5f"
	labID   = "7a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
	ownerID = "11111111-2222-4333-8444-555555555555"
)

// fakeConnect serves two machines: gpu1, which the person owns and which publishes jupyter, and lab-ssh,
// shared with SSH only and publishing nothing. mounts records the mount preferences set.
type fakeConnect struct {
	mu     sync.Mutex
	empty  bool
	mounts []string
}

func machineSummary(id, name string, mine bool, perms []string) map[string]any {
	return map[string]any{
		"id": id, "name": name, "kind": "PERSONAL", "mine": mine, "online": true, "os": "linux",
		"daemonVersion": "v0.1.29", "policyVersion": 3, "permissions": perms, "hostname": name, "arch": "amd64",
		"lastOnlineAt": nil, "myGrantExpiresAt": nil, "transport": "quic",
	}
}

func machineDetail(id, name string, mine bool, perms []string, services []map[string]any) map[string]any {
	d := machineSummary(id, name, mine, perms)
	d["services"] = services
	d["grants"] = []any{}
	d["addresses"] = []any{}
	d["appliedPolicyVersion"] = 3
	return d
}

func (c *fakeConnect) handler() http.Handler {
	jupyter := []map[string]any{{"name": "jupyter", "port": 8888, "protocol": "HTTP", "publicRoute": false, "routes": []any{}, "users": 1, "mounted": nil}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/machines", func(w http.ResponseWriter, _ *http.Request) {
		items := []any{}
		if !c.empty {
			items = append(items, machineSummary(gpu1ID, "gpu1", true, []string{}), machineSummary(labID, "lab-ssh", false, []string{"SSH"}))
		}
		writeJSON(w, map[string]any{"items": items})
	})
	mux.HandleFunc("GET /api/v1/machines/{id}", func(w http.ResponseWriter, r *http.Request) {
		switch r.PathValue("id") {
		case gpu1ID:
			writeJSON(w, machineDetail(gpu1ID, "gpu1", true, []string{}, jupyter))
		case labID:
			writeJSON(w, machineDetail(labID, "lab-ssh", false, []string{"SSH"}, []map[string]any{}))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"code":"not_found"}`)
		}
	})
	mux.HandleFunc("PUT /api/v1/me/mounts/{machine}/{service}", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.mounts = append(c.mounts, r.PathValue("machine")+"/"+r.PathValue("service")+" "+strings.TrimSpace(string(body)))
		c.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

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

func compatEnv(t *testing.T, c *fakeConnect) *cmdtest.Env {
	t.Helper()
	srv := httptest.NewServer(c.handler())
	t.Cleanup(srv.Close)
	t.Setenv("HSULAB_CONNECT", srv.URL+"/api/v1")
	t.Setenv("HSULAB_CONFIG_DIR", t.TempDir())
	t.Setenv("HSULAB_CREDENTIAL_STORE", "file")
	portal := http.NewServeMux()
	portal.HandleFunc("POST /api/v1/me/connect-token", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{"access_token": "connect-token", "expires_in": 300})
	})
	return cmdtest.New(t, portal, nil)
}

// result is what a golden file pins: the exit code, the error code, and stdout.
func result(env *cmdtest.Env, build func(*cmdutil.Factory) *cobra.Command, args ...string) string {
	err := env.Run(build, args...)
	exit, code := 0, ""
	if err != nil {
		exit, code = int(err.Exit), err.Code
	}
	return fmt.Sprintf("exit=%d code=%s\n%s", exit, code, env.Out.String())
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "v0.1.29", name)
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("%s changed from v0.1.29:\n--- want\n%s\n--- got\n%s", name, want, got)
	}
}

// compatCases are the old commands whose output is pinned to v0.1.29.
var compatCases = []struct {
	golden string
	build  func(*cmdutil.Factory) *cobra.Command
	args   []string
	empty  bool
}{
	{"connect_list.txt", NewCmd, []string{"list"}, false},
	{"connect_list_empty.txt", NewCmd, []string{"list"}, true},
	{"connect_on.txt", NewCmd, []string{"on", "jupyter.gpu1", "--port", "18888"}, false},
	{"connect_off.txt", NewCmd, []string{"off", "jupyter.gpu1"}, false},
	{"connect_on_unknown.txt", NewCmd, []string{"on", "jupyter.nope"}, false},
	{"connect_on_bad_form.txt", NewCmd, []string{"on", "jupyter"}, false},
	{"machine_list.txt", machinecmd.NewCmd, []string{"list"}, false},
	{"machine_show.txt", machinecmd.NewCmd, []string{"show", "lab-ssh"}, false},
	{"machine_show_unknown.txt", machinecmd.NewCmd, []string{"show", "nope"}, false},
	{"machine_service_list.txt", machinecmd.NewCmd, []string{"service", "list", "gpu1"}, false},
	{"machine_service_list_none.txt", machinecmd.NewCmd, []string{"service", "list", "lab-ssh"}, false},
}

func TestCompatOldCommandsKeepV0129Output(t *testing.T) {
	for _, tc := range compatCases {
		t.Run(tc.golden, func(t *testing.T) {
			c := &fakeConnect{empty: tc.empty}
			env := compatEnv(t, c)
			(&fakeDaemon{}).start(t)
			golden(t, tc.golden, result(env, tc.build, tc.args...))
		})
	}
}
