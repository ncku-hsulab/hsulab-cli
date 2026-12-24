package connectcmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
)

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
	ssh    bool // the owner's grant names SSH accounts
	ports  any  // the ports the owner's grant opens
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
	if c.ports == nil {
		c.ports = []any{}
	}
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
	mux.HandleFunc("GET /api/v1/mesh-network", func(w http.ResponseWriter, _ *http.Request) {
		nodes := []any{}
		if !c.empty {
			for i, m := range [][2]string{{gpu1ID, "gpu1"}, {labID, "lab-ssh"}} {
				nodes = append(nodes, map[string]any{"id": m[0], "name": m[1], "owner": "me", "kind": "PERSONAL", "online": true, "canOpen": true, "address": "10.77.0." + strconv.Itoa(i+1)})
			}
		}
		writeJSON(w, map[string]any{
			"nodes": nodes, "selectors": []any{map[string]any{"id": "mine", "type": "owner-machines", "label": "me", "members": []string{gpu1ID}}},
			"grants": []any{map[string]any{"to": gpu1ID, "selector": "mine", "ssh": c.ssh, "ports": c.ports}},
		})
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
	if hint := env.ErrOut.String(); !strings.Contains(hint, "connect machine list") {
		t.Fatalf("hint = %q", hint)
	}
}
