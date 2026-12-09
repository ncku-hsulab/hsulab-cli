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
	"github.com/spf13/pflag"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/machinecmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/sshcmd"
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

// The grouped `hsulab connect` commands are the old commands under new names: same JSON, same exit codes. Each
// is compared with the v0.1.29 golden file of the command it replaces.
var aliasCases = []struct {
	golden string
	args   []string
	empty  bool
}{
	{"connect_list.txt", []string{"service", "list"}, false},
	{"connect_list_empty.txt", []string{"service", "list"}, true},
	{"connect_on.txt", []string{"service", "mount", "jupyter.gpu1", "--port", "18888"}, false},
	{"connect_off.txt", []string{"service", "unmount", "jupyter.gpu1"}, false},
	{"connect_on_unknown.txt", []string{"service", "mount", "jupyter.nope"}, false},
	{"connect_on_bad_form.txt", []string{"service", "mount", "jupyter"}, false},
	{"machine_list.txt", []string{"machine", "list"}, false},
	{"machine_show.txt", []string{"machine", "show", "lab-ssh"}, false},
	{"machine_show_unknown.txt", []string{"machine", "show", "nope"}, false},
	{"machine_service_list.txt", []string{"machine", "service", "list", "gpu1"}, false},
	{"machine_service_list_none.txt", []string{"machine", "service", "list", "lab-ssh"}, false},
}

func TestCompatConnectAliasesMatchTheOldCommands(t *testing.T) {
	for _, tc := range aliasCases {
		t.Run(strings.Join(tc.args, "_"), func(t *testing.T) {
			env := compatEnv(t, &fakeConnect{empty: tc.empty})
			d := &fakeDaemon{}
			d.start(t)
			golden(t, tc.golden, result(env, NewCmd, tc.args...))
		})
	}
}

// mount and unmount do what on and off do: the same daemon toggle and the same mount preference in Connect.
func TestServiceMountIsConnectOn(t *testing.T) {
	run := func(args ...string) ([]localapi.ConnectServiceToggle, []string) {
		c := &fakeConnect{}
		env := compatEnv(t, c)
		d := &fakeDaemon{}
		d.start(t)
		if err := env.Run(NewCmd, args...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return d.toggles, c.mounts
	}
	for _, pair := range [][2][]string{
		{{"on", "jupyter.gpu1", "--port", "18888"}, {"service", "mount", "jupyter.gpu1", "--port", "18888"}},
		{{"off", "jupyter.gpu1"}, {"service", "unmount", "jupyter.gpu1"}},
	} {
		oldToggles, oldMounts := run(pair[0]...)
		newToggles, newMounts := run(pair[1]...)
		if fmt.Sprint(oldToggles) != fmt.Sprint(newToggles) || fmt.Sprint(oldMounts) != fmt.Sprint(newMounts) || len(newToggles) != 1 {
			t.Fatalf("%v: %v %v, %v: %v %v", pair[0], oldToggles, oldMounts, pair[1], newToggles, newMounts)
		}
	}
}

// A machine reached only with SSH, publishing nothing, is listed by `connect machine list`, and `connect service
// list` for it is an empty list, not an error.
func TestSSHOnlyMachineWithoutServicesIsListed(t *testing.T) {
	env := compatEnv(t, &fakeConnect{})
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

// An empty `connect list` stays [] on stdout; only a terminal gets the hint, on stderr.
func TestEmptyListHintOnlyOnATerminal(t *testing.T) {
	env := compatEnv(t, &fakeConnect{empty: true})
	if err := env.Run(NewCmd, "list"); err != nil || strings.TrimSpace(env.Out.String()) != "[]" || env.ErrOut.Len() != 0 {
		t.Fatalf("pipe: out %q err %q, %v", env.Out, env.ErrOut, err)
	}
	env.Factory.IOStreams.SetTTY(true)
	if err := env.Run(NewCmd, "list"); err != nil || strings.TrimSpace(env.Out.String()) != "[]" {
		t.Fatalf("terminal: out %q, %v", env.Out, err)
	}
	if hint := env.ErrOut.String(); !strings.Contains(hint, "connect machine list") || !strings.Contains(hint, "connect ssh status") {
		t.Fatalf("hint = %q", hint)
	}
}

// The grouped commands have the flags of the commands they stand for, so old scripts' flags work under both names.
func TestAliasesKeepTheOldFlags(t *testing.T) {
	f := &cmdutil.Factory{}
	connect := NewCmd(f)
	machine := machinecmd.NewCmd(f)
	find := func(root *cobra.Command, path ...string) *cobra.Command {
		c, _, err := root.Find(path)
		if err != nil || c == root {
			t.Fatalf("%v: %v", path, err)
		}
		return c
	}
	flags := func(c *cobra.Command) string {
		var out []string
		c.Flags().VisitAll(func(fl *pflag.Flag) { out = append(out, fl.Name+"="+fl.DefValue) })
		return strings.Join(out, " ")
	}
	for _, pair := range [][2]*cobra.Command{
		{find(connect, "machine", "list"), find(machine, "list")},
		{find(connect, "machine", "show"), find(machine, "show")},
		{find(connect, "machine", "add"), find(machine, "add")},
		{find(connect, "machine", "requests"), find(machine, "requests")},
		{find(connect, "machine", "service", "add"), find(machine, "service", "add")},
		{find(connect, "machine", "service", "update"), find(machine, "service", "update")},
		{find(connect, "machine", "service", "remove"), find(machine, "service", "remove")},
		{find(connect, "service", "mount"), find(connect, "on")},
		{find(connect, "service", "unmount"), find(connect, "off")},
		{find(connect, "ssh", "status"), find(sshcmd.NewCmd(f), "status")},
		{find(connect, "ssh", "setup"), find(sshcmd.NewCmd(f), "setup")},
	} {
		if flags(pair[0]) != flags(pair[1]) {
			t.Errorf("%s: %s, %s: %s", pair[0].CommandPath(), flags(pair[0]), pair[1].CommandPath(), flags(pair[1]))
		}
	}
	if c := find(connect, "machine", "add"); c.Flags().Lookup("kind").DefValue != "PERSONAL" {
		t.Fatal("connect machine add must default to PERSONAL")
	}
}

// Shell completion offers the grouped commands next to the old ones.
func TestCompletionOffersTheGroupedCommands(t *testing.T) {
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
	for _, want := range []string{"machine\t", "service\t", "ssh\t", "doctor\t", "list\t", "on\t", "off\t"} {
		if !strings.Contains(got, want) {
			t.Errorf("connect completion lacks %q:\n%s", want, got)
		}
	}
	if got := complete("connect", "service", ""); !strings.Contains(got, "mount\t") || !strings.Contains(got, "unmount\t") {
		t.Errorf("service completion:\n%s", got)
	}
	if got := complete("connect", "machine", "service", ""); !strings.Contains(got, "update\t") {
		t.Errorf("machine service completion:\n%s", got)
	}
}
