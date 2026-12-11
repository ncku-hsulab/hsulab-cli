package connectcmd

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

const (
	gpu1ID   = "6f1c2d3e-4a5b-4c6d-8e7f-0a1b2c3d4e5f"
	labID    = "7a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
	sharedID = "22222222-3333-4444-8555-666666666666"
	ownerID  = "11111111-2222-4333-8444-555555555555"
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
			items = append(items, machineSummary(gpu1ID, "gpu1", true, []string{}), machineSummary(labID, "lab-ssh", false, []string{"SSH"}),
				machineSummary(sharedID, "shared", false, []string{"FORWARD"}))
		}
		writeJSON(w, map[string]any{"items": items})
	})
	mux.HandleFunc("GET /api/v1/machines/{id}", func(w http.ResponseWriter, r *http.Request) {
		switch r.PathValue("id") {
		case gpu1ID:
			writeJSON(w, machineDetail(gpu1ID, "gpu1", true, []string{}, jupyter))
		case labID:
			writeJSON(w, machineDetail(labID, "lab-ssh", false, []string{"SSH"}, []map[string]any{}))
		case sharedID:
			writeJSON(w, machineDetail(sharedID, "shared", false, []string{"FORWARD"}, []map[string]any{}))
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

// fakeDaemon is hsulabd's local API: it records the mount toggles and address requests it was asked for, and serves the
// mounts and addresses a test sets.
type fakeDaemon struct {
	mu        sync.Mutex
	toggles   []localapi.ConnectServiceToggle
	addresses []localapi.ConnectMachineRef
	// mounts is what GET /v1/connect/status reports.
	mounts []localapi.ConnectMount
	// address is the answer to POST /v1/connect/address.
	address localapi.ConnectMachineAddress
	// releases records the POST /v1/connect/address/release calls; releaseFails makes them fail.
	releases     []localapi.ConnectMachineRef
	releaseFails bool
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
	mux.HandleFunc("POST /v1/connect/address", func(w http.ResponseWriter, r *http.Request) {
		var body localapi.ConnectMachineRef
		_ = json.NewDecoder(r.Body).Decode(&body)
		d.mu.Lock()
		d.addresses = append(d.addresses, body)
		out := d.address
		d.mu.Unlock()
		writeJSON(w, out)
	})
	mux.HandleFunc("POST /v1/connect/address/release", func(w http.ResponseWriter, r *http.Request) {
		var body localapi.ConnectMachineRef
		_ = json.NewDecoder(r.Body).Decode(&body)
		d.mu.Lock()
		d.releases = append(d.releases, body)
		fail := d.releaseFails
		d.mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /v1/connect/status", func(w http.ResponseWriter, _ *http.Request) {
		d.mu.Lock()
		out := localapi.ConnectStatus{Mounts: d.mounts}
		d.mu.Unlock()
		writeJSON(w, out)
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

func testEnv(t *testing.T, c *fakeConnect) *cmdtest.Env {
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

// service mount and unmount ask hsulabd and Connect for exactly one change each.
func TestServiceMountAndUnmount(t *testing.T) {
	for _, tc := range []struct {
		args  []string
		state string
	}{
		{[]string{"service", "mount", "jupyter.gpu1"}, "mounted"},
		{[]string{"service", "unmount", "jupyter.gpu1"}, "unmounted"},
	} {
		c := &fakeConnect{}
		env := testEnv(t, c)
		d := &fakeDaemon{}
		d.start(t)
		if err := env.Run(NewCmd, tc.args...); err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		if len(d.toggles) != 1 || d.toggles[0].Service != "jupyter" || d.toggles[0].Enabled != (tc.state == "mounted") {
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

// A machine reached only with SSH, publishing nothing, is listed by `connect machine list`, and `connect service
// list` for it is an empty list, not an error.
func TestSSHOnlyMachineWithoutServicesIsListed(t *testing.T) {
	env := testEnv(t, &fakeConnect{})
	if err := env.Run(NewCmd, "machine", "list"); err != nil {
		t.Fatal(err)
	}
	var machines []struct {
		Name        string   `json:"name"`
		Permissions []string `json:"permissions"`
	}
	if err := json.Unmarshal(env.Out.Bytes(), &machines); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, m := range machines {
		found = found || (m.Name == "lab-ssh" && strings.Join(m.Permissions, ",") == "SSH")
	}
	if !found {
		t.Fatalf("lab-ssh missing: %s", env.Out)
	}
	if err := env.Run(NewCmd, "service", "list", "lab-ssh"); err != nil || strings.TrimSpace(env.Out.String()) != "[]" {
		t.Fatalf("service list lab-ssh = %q, %v", env.Out, err)
	}
}

// An empty `connect service list` stays [] on stdout; only a terminal gets the hint, on stderr.
func TestEmptyListHintOnlyOnATerminal(t *testing.T) {
	env := testEnv(t, &fakeConnect{empty: true})
	if err := env.Run(NewCmd, "service", "list"); err != nil || strings.TrimSpace(env.Out.String()) != "[]" || env.ErrOut.Len() != 0 {
		t.Fatalf("pipe: out %q err %q, %v", env.Out, env.ErrOut, err)
	}
	env.Factory.IOStreams.SetTTY(true)
	if err := env.Run(NewCmd, "service", "list"); err != nil || strings.TrimSpace(env.Out.String()) != "[]" {
		t.Fatalf("terminal: out %q, %v", env.Out, err)
	}
	if hint := env.ErrOut.String(); !strings.Contains(hint, "connect machine list") || !strings.Contains(hint, "connect ssh status") {
		t.Fatalf("hint = %q", hint)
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
