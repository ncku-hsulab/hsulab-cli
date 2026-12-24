package connectview

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"testing"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

func TestTypeOf(t *testing.T) {
	for _, tc := range []struct {
		protocol string
		port     int
		want     string
	}{
		{"TCP", 22, "ssh"},
		{"TCP", 445, "smb"},
		{"TCP", 80, "web"},
		{"TCP", 443, "web"},
		{"HTTP", 8888, "web"},
		{"TCP", 3389, "rdp"},
		{"TCP", 5900, "vnc"},
		{"TCP", 5432, "postgres"},
		{"TCP", 3306, "mysql"},
		{"TCP", 1935, "rtmp"},
		{"TCP", 554, "rtsp"},
		{"TCP", 8000, "other"},
		{"UDP", 3389, "other"},
		{"TCP", 0, "other"},
	} {
		if got := TypeOf(tc.protocol, tc.port).Key; got != tc.want {
			t.Errorf("%s %d = %s, want %s", tc.protocol, tc.port, got, tc.want)
		}
	}
}

func TestLink(t *testing.T) {
	const host = "gpu1.hsulab.internal"
	for _, tc := range []struct {
		key, goos, account string
		port               int
		want               string
	}{
		{"ssh", "linux", "alice", 22, "ssh alice@" + host},
		{"ssh", "linux", "", 22, "ssh " + host},
		{"smb", "linux", "", 445, "hsulab connect smb setup gpu1"},
		{"web", "linux", "", 80, "http://" + host},
		{"web", "linux", "", 443, "https://" + host},
		{"web", "linux", "", 8888, "http://" + host + ":8888"},
		{"rdp", "windows", "", 3389, "mstsc /v:" + host + ":3389"},
		{"rdp", "darwin", "", 3389, "rdp://full%20address=s:" + host + ":3389"},
		{"rdp", "linux", "", 3389, "rdp://" + host + ":3389"},
		{"vnc", "darwin", "", 5900, "vnc://" + host},
		{"rtsp", "linux", "", 554, "rtsp://" + host},
		{"postgres", "linux", "", 5432, ""},
		{"other", "linux", "", 9000, ""},
	} {
		kind, ok := TypeByKey(tc.key)
		if got := Link(kind, tc.goos, "gpu1", host, tc.account, tc.port); !ok || got != tc.want {
			t.Errorf("%s on %s = %q, want %q", tc.key, tc.goos, got, tc.want)
		}
	}
}

const (
	laptop = "00000000-0000-4000-8000-000000000001"
	gpu    = "00000000-0000-4000-8000-000000000002"
	nas    = "00000000-0000-4000-8000-000000000003"
	other  = "00000000-0000-4000-8000-000000000004"
	twin   = "00000000-0000-4000-8000-000000000005"
)

// testView: my laptop and gpu1, a lab NAS shared by role, another person's machine nobody shared with me, and one of
// theirs that has the name of mine.
func testView(t *testing.T) View {
	t.Helper()
	var items []connectapi.Machine
	var network connectapi.MeshNetwork
	for text, out := range map[string]any{
		`[{"id":"` + laptop + `","name":"laptop","kind":"PERSONAL","mine":true,"online":true},
		  {"id":"` + gpu + `","name":"gpu1","kind":"PERSONAL","mine":true,"online":true}]`: &items,
		`{"nodes":[
		  {"id":"` + laptop + `","name":"laptop","owner":"me","kind":"PERSONAL","online":true,"address":"10.77.0.1","canOpen":true},
		  {"id":"` + gpu + `","name":"gpu1","owner":"me","kind":"PERSONAL","online":true,"address":"10.77.0.2","canOpen":true},
		  {"id":"` + nas + `","name":"nas","owner":"","kind":"LAB","online":false,"address":"10.77.0.3","canOpen":false},
		  {"id":"` + other + `","name":"theirs","owner":"bob","kind":"PERSONAL","online":true,"address":"10.77.0.4","canOpen":false},
		  {"id":"` + twin + `","name":"gpu1","owner":"bob","kind":"PERSONAL","online":true,"address":"10.77.0.5","canOpen":false}],
		 "selectors":[
		  {"id":"own","type":"owner-machines","label":"me","members":["` + laptop + `","` + gpu + `"]},
		  {"id":"role","type":"role","label":"Member","members":[],"mine":true},
		  {"id":"bob","type":"user","label":"me","members":["` + other + `"]},
		  {"id":"gw","type":"gateway","label":"gateway","members":["gateway"]}],
		 "grants":[
		  {"to":"` + gpu + `","selector":"own","ssh":true,"ports":"all"},
		  {"to":"` + nas + `","selector":"role","ssh":false,"ports":[{"proto":"TCP","from":445,"to":445},{"proto":"TCP","from":22,"to":22},{"proto":"TCP","from":8000,"to":8100},{"proto":"UDP","from":53,"to":53}]},
		  {"to":"` + nas + `","selector":"role","ssh":false,"ports":[{"proto":"TCP","from":445,"to":445}]},
		  {"to":"` + nas + `","selector":"gw","ssh":false,"ports":[{"proto":"TCP","from":5000,"to":5000}]},
		  {"to":"` + other + `","selector":"bob","ssh":true,"ports":"all"},
		  {"to":"` + twin + `","selector":"role","ssh":false,"ports":[{"proto":"TCP","from":80,"to":80}]}]}`: &network,
	} {
		if err := json.Unmarshal([]byte(text), out); err != nil {
			t.Fatal(err)
		}
	}
	view, err := build(items, network)
	if err != nil {
		t.Fatal(err)
	}
	return view
}

func machine(t *testing.T, v View, id string) *Machine {
	t.Helper()
	for i := range v.Machines {
		if v.Machines[i].ID == id {
			return &v.Machines[i]
		}
	}
	t.Fatalf("%s is not in the view", id)
	return nil
}

func rows(m *Machine) []string {
	var out []string
	for _, s := range m.Services() {
		out = append(out, s.Type+" "+s.Name+" "+s.Address)
	}
	return out
}

func TestServicesOfOwnAndSharedMachines(t *testing.T) {
	v := testView(t)
	for _, m := range v.Machines {
		if m.ID == other {
			t.Fatal("a share for someone else must not count, whatever its label says")
		}
	}
	g := machine(t, v, gpu)
	g.Declared = []Declared{{"jupyter", "HTTP", 8888}, {"db", "TCP", 5432}}
	g.Accounts = []string{"alice"}
	if got, want := rows(g), []string{
		"web jupyter gpu1.hsulab.internal:8888", "postgres db gpu1.hsulab.internal:5432", "ssh ssh gpu1.hsulab.internal:22", "other all-ports gpu1.hsulab.internal",
	}; !slices.Equal(got, want) {
		t.Fatalf("gpu1 = %q", got)
	}
	if ssh := g.Services()[2]; ssh.Open != "ssh alice@gpu1.hsulab.internal" || ssh.IP != "10.77.0.2" || !ssh.Mine {
		t.Fatalf("ssh row = %+v", ssh)
	}
	n := machine(t, v, nas)
	n.Declared = []Declared{{"files", "TCP", 445}, {"admin", "HTTP", 5000}}
	// Port 22 without accounts is no login, port 5000 is open to the gateway only, and 445 is listed once.
	if got, want := rows(n), []string{
		"smb files nas.hsulab.internal:445", "other tcp-8000-8100 nas.hsulab.internal:8000-8100", "other udp-53 nas.hsulab.internal:53",
	}; !slices.Equal(got, want) {
		t.Fatalf("nas = %q", got)
	}
	if !n.Allows("TCP", 8050) || n.Allows("TCP", 5000) || n.AllowsSSH() {
		t.Fatal("wrong ports allowed")
	}
	// The name gpu1 means my machine here, so the other one is addressed by IP.
	if got := rows(machine(t, v, twin)); !slices.Equal(got, []string{"web web 10.77.0.5:80"}) {
		t.Fatalf("twin = %q", got)
	}
}

func TestFind(t *testing.T) {
	v := testView(t)
	for ref, want := range map[string]string{"gpu1": gpu, "GPU1.hsulab.internal": gpu, twin: twin, "nas": nas} {
		if m, err := v.Find(ref); err != nil || m.ID != want {
			t.Errorf("Find(%s) = %s, %v", ref, m.ID, err)
		}
	}
	if _, err := v.Find("theirs"); clierr.AsError(err).Code != "machine_not_found" {
		t.Errorf("theirs: %v", err)
	}
}

func TestReachExplainsEachFailure(t *testing.T) {
	v := testView(t)
	refused := errors.New("refused")
	for _, tc := range []struct {
		name          string
		id, here      string
		port          int
		joined, local bool
		resolves      string
		dial          error
		want, code    string
	}{
		{name: "by name", id: gpu, port: 445, joined: true, local: true, resolves: "10.77.0.2", want: "gpu1.hsulab.internal"},
		{name: "name unknown here", id: gpu, port: 445, joined: true, local: true, want: "10.77.0.2"},
		{name: "name leads elsewhere", id: gpu, port: 445, joined: true, local: true, resolves: "192.0.2.1", want: "10.77.0.2"},
		{name: "not joined", id: gpu, port: 445, dial: refused, code: "not_joined"},
		{name: "offline", id: nas, port: 445, joined: true, local: true, dial: refused, code: "machine_offline"},
		{name: "not shared", id: twin, port: 445, joined: true, local: true, dial: refused, code: "port_not_shared"},
		{name: "no system network", id: gpu, port: 445, joined: true, dial: refused, code: "no_system_network"},
		{name: "own address missing", id: gpu, here: "x", port: 445, joined: true, local: true, dial: refused, code: "computer_not_on_mesh"},
		{name: "nothing there", id: gpu, port: 445, joined: true, local: true, dial: refused, code: "port_unreachable"},
	} {
		n := Network{
			Computer: func(context.Context) Computer { return Computer{Joined: tc.joined, MachineID: cmp.Or(tc.here, laptop)} },
			Lookup: func(context.Context, string) ([]netip.Addr, error) {
				if tc.resolves == "" {
					return nil, errors.New("no such host")
				}
				return []netip.Addr{netip.MustParseAddr(tc.resolves)}, nil
			},
			Dial:  func(context.Context, string) error { return tc.dial },
			Local: func(string) bool { return tc.local },
		}
		host, err := n.Reach(t.Context(), v, *machine(t, v, tc.id), tc.port)
		if tc.code == "" {
			if err != nil || host != tc.want {
				t.Errorf("%s: %q, %v", tc.name, host, err)
			}
			continue
		}
		if e := clierr.AsError(err); e.Code != tc.code || e.Hint == "" {
			t.Errorf("%s: %+v", tc.name, e)
		}
	}
}
