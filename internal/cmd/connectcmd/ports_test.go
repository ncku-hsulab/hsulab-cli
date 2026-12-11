package connectcmd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/agentunit"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/sshcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
	"github.com/ncku-hsulab/hsulab-cli/internal/logging"
)

// agentCalls records the commands the agent manager would run (launchctl, systemctl, schtasks). alive is what the fake
// service manager reports for queries (Alive).
type agentCalls struct {
	mu      sync.Mutex
	calls   []string
	alive   bool
	queries []string
}

func (r *agentCalls) query(_ context.Context, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queries = append(r.queries, name+" "+strings.Join(args, " "))
	if !r.alive {
		return []byte("inactive"), errors.New("not running")
	}
	switch name {
	case "launchctl":
		return []byte("\tstate = running\n"), nil
	case "systemctl":
		return []byte("active\n"), nil
	case "powershell":
		return []byte("Running\r\n"), nil
	}
	return nil, errors.New("unexpected query " + name)
}

func (r *agentCalls) run(_ context.Context, name string, args ...string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	return nil
}

func (r *agentCalls) saw(call string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.calls {
		if c == call {
			return true
		}
	}
	return false
}

// fakeAgentHost installs the owner port agent into a temporary home, as a Linux user, and records the commands.
func fakeAgentHost(t *testing.T) (*agentunit.Host, *agentCalls) {
	t.Helper()
	home := t.TempDir()
	rec := &agentCalls{}
	host := &agentunit.Host{
		Goos: "linux", Home: home, ConfigHome: filepath.Join(home, ".config"), UID: "501",
		Exe: "/opt/hsulab bin/hsulab", Env: map[string]string{"HSULAB_CREDENTIAL_STORE": "file"}, Run: rec.run, Query: rec.query,
	}
	saved := portAgentHost
	portAgentHost = func() (*agentunit.Host, error) { return host, nil }
	t.Cleanup(func() { portAgentHost = saved })
	return host, rec
}

// fakeTunnel answers the device check: a nil cause means this computer has a device key.
func fakeTunnel(t *testing.T, hasDevice bool) {
	t.Helper()
	saved := portTunnel
	portTunnel = func(*cmdutil.Factory) (sshcmd.PortTunnel, error) {
		if !hasDevice {
			return sshcmd.PortTunnel{}, errNoDevice(nil)
		}
		return sshcmd.PortTunnel{}, nil
	}
	t.Cleanup(func() { portTunnel = saved })
}

// compact removes the spaces the JSON printer adds, so tests read the keys and values as data.
func compact(s string) string { return strings.Join(strings.Fields(s), "") }

func portsOnDisk(t *testing.T) []portEntry {
	t.Helper()
	list, err := loadPorts()
	if err != nil {
		t.Fatal(err)
	}
	return list.Ports
}

// `hsulab connect port` keeps the port open through the agent, prints the host, and remembers the port.
func TestPortAddKeepsPortAndPrintsHost(t *testing.T) {
	env := testEnv(t, &fakeConnect{})
	d := &fakeDaemon{address: localapi.ConnectMachineAddress{Machine: "gpu1", Address: "127.77.0.2", Host: "gpu1.hsulab.internal"}}
	d.start(t)
	host, rec := fakeAgentHost(t)
	fakeTunnel(t, true)
	if err := env.Run(NewCmd, "port", "gpu1", "5432"); err != nil {
		t.Fatalf("port: %v\n%s", err, env.ErrOut)
	}
	out := compact(env.Out.String())
	for _, want := range []string{`"machine":"gpu1"`, `"port":5432`, `"host":"gpu1.hsulab.internal:5432"`, `"address":"127.77.0.2"`, `"state":"waiting"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %s:\n%s", want, env.Out.String())
		}
	}
	if strings.Contains(out, "until") {
		t.Fatalf("a kept port must not report an expiry:\n%s", env.Out.String())
	}
	if got := portsOnDisk(t); len(got) != 1 || got[0].Machine != "gpu1" || got[0].Port != 5432 || got[0].MachineID != gpu1ID {
		t.Fatalf("persisted ports = %+v", got)
	}
	unit := filepath.Join(host.ConfigHome, "systemd", "user", "hsulab-connect-ports.service")
	raw, err := os.ReadFile(unit)
	if err != nil {
		t.Fatalf("agent definition: %v", err)
	}
	if !strings.Contains(string(raw), `ExecStart="/opt/hsulab bin/hsulab" "connect" "ports-agent"`) {
		t.Fatalf("agent definition runs the wrong command:\n%s", raw)
	}
	if !rec.saw("systemctl --user enable --now hsulab-connect-ports.service") {
		t.Fatalf("agent not started: %v", rec.calls)
	}
	if len(d.addresses) != 1 || d.addresses[0].MachineID != gpu1ID {
		t.Fatalf("hsulabd was not asked for the machine's address: %+v", d.addresses)
	}
}

// Adding a port twice keeps one entry; removing the last one stops the agent and removes its definition.
func TestPortAddIsIdempotentAndRemoveStopsTheAgent(t *testing.T) {
	env := testEnv(t, &fakeConnect{})
	d := &fakeDaemon{address: localapi.ConnectMachineAddress{Machine: "gpu1", Address: "127.77.0.2", Host: "gpu1.hsulab.internal"}}
	d.start(t)
	host, _ := fakeAgentHost(t)
	fakeTunnel(t, true)
	unit := filepath.Join(host.ConfigHome, "systemd", "user", "hsulab-connect-ports.service")
	for _, args := range [][]string{{"port", "gpu1", "5432"}, {"port", "gpu1", "5432"}, {"port", "gpu1", "5433"}} {
		if err := env.Run(NewCmd, args...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	if got := portsOnDisk(t); len(got) != 2 {
		t.Fatalf("two ports expected, got %+v", got)
	}
	if err := env.Run(NewCmd, "port", "rm", "gpu1", "5432"); err != nil {
		t.Fatalf("rm: %v", err)
	}
	// gpu1 still has a port, so its requested name stays.
	if len(d.releases) != 0 {
		t.Fatalf("released while the machine still has a port: %+v", d.releases)
	}
	if _, err := os.Stat(unit); err != nil {
		t.Fatalf("the agent must keep running while another port is kept: %v", err)
	}
	if err := env.Run(NewCmd, "port", "rm", "gpu1", "5433"); err != nil {
		t.Fatalf("rm last: %v", err)
	}
	if len(d.releases) != 1 || d.releases[0].MachineID != gpu1ID {
		t.Fatalf("last port of gpu1 removed without releasing its name: %+v", d.releases)
	}
	if got := portsOnDisk(t); len(got) != 0 {
		t.Fatalf("ports left: %+v", got)
	}
	if _, err := os.Stat(unit); !os.IsNotExist(err) {
		t.Fatalf("agent definition left after the last port was removed: %v", err)
	}
	err := env.Run(NewCmd, "port", "rm", "gpu1", "5433")
	if err == nil || err.Code != "port_not_open" {
		t.Fatalf("removing a port that is not kept: %+v", err)
	}
}

// A port that is a declared service is reported, not added, when hsulabd already mounts it.
func TestPortOnMountedServiceIsReportedNotAdded(t *testing.T) {
	defer i18n.Set(i18n.English)()
	env := testEnv(t, &fakeConnect{})
	d := &fakeDaemon{mounts: []localapi.ConnectMount{{MachineID: gpu1ID, Machine: "gpu1", Service: "jupyter", Port: 8888, Enabled: true}}}
	d.start(t)
	fakeAgentHost(t)
	fakeTunnel(t, true)
	if err := env.Run(NewCmd, "port", "gpu1", "8888"); err != nil {
		t.Fatalf("port: %v", err)
	}
	if got := compact(env.Out.String()); !strings.Contains(got, `"state":"mounted"`) {
		t.Fatalf("output: %s", env.Out.String())
	}
	if len(portsOnDisk(t)) != 0 {
		t.Fatal("a declared service was kept as an owner port")
	}
}

// A declared service that is not mounted is not an owner port either: the answer says to mount it.
func TestPortOnUnmountedServiceIsRefused(t *testing.T) {
	defer i18n.Set(i18n.English)()
	env := testEnv(t, &fakeConnect{})
	d := &fakeDaemon{}
	d.start(t)
	fakeAgentHost(t)
	fakeTunnel(t, true)
	err := env.Run(NewCmd, "port", "gpu1", "8888")
	if err == nil || err.Code != "port_is_service" || !strings.Contains(err.Message, "hsulab connect service mount jupyter") {
		t.Fatalf("got %+v", err)
	}
	if len(portsOnDisk(t)) != 0 {
		t.Fatal("refused port was persisted")
	}
}

// Without this computer's device key nothing is installed or persisted, and the answer says how to fix it.
func TestPortWithoutDeviceKeyChangesNothing(t *testing.T) {
	defer i18n.Set(i18n.English)()
	env := testEnv(t, &fakeConnect{})
	d := &fakeDaemon{}
	d.start(t)
	host, rec := fakeAgentHost(t)
	fakeTunnel(t, false)
	err := env.Run(NewCmd, "port", "gpu1", "5432")
	if err == nil || err.Code != "device_not_ready" || err.Hint == "" {
		t.Fatalf("got %+v", err)
	}
	if len(rec.calls) != 0 || len(portsOnDisk(t)) != 0 {
		t.Fatalf("agent %v or ports %+v changed without a device", rec.calls, portsOnDisk(t))
	}
	if _, statErr := os.Stat(filepath.Join(host.ConfigHome, "systemd", "user", "hsulab-connect-ports.service")); !os.IsNotExist(statErr) {
		t.Fatal("agent definition written without a device")
	}
}

// Only the machine's owner can keep its ports open; a machine shared for forwards is refused for its ports.
func TestPortNeedsOwner(t *testing.T) {
	defer i18n.Set(i18n.English)()
	env := testEnv(t, &fakeConnect{})
	fakeAgentHost(t)
	fakeTunnel(t, true)
	err := env.Run(NewCmd, "port", "shared", "2222")
	if err == nil || err.Code != "not_owner" {
		t.Fatalf("got %+v", err)
	}
	// A machine shared for SSH only is not reachable for forwards at all.
	if err := env.Run(NewCmd, "port", "lab-ssh", "2222"); err == nil || err.Code != "machine_not_found" {
		t.Fatalf("SSH-only machine: %+v", err)
	}
}

// `hsulab connect status` shows each owner port with what the agent reported, while the service manager says the agent
// runs. When it does not, every row says agent_not_running, whatever the report file holds.
func TestStatusShowsOwnerPortState(t *testing.T) {
	env := testEnv(t, &fakeConnect{})
	d := &fakeDaemon{}
	d.start(t)
	_, rec := fakeAgentHost(t)
	if err := savePorts(portList{Ports: []portEntry{{MachineID: gpu1ID, Machine: "gpu1", Port: 5432}}}); err != nil {
		t.Fatal(err)
	}
	if err := writeAgentReport(portAgentReport{Ports: []portAgentState{
		{MachineID: gpu1ID, Machine: "gpu1", Port: 5432, Host: "gpu1.hsulab.internal", Address: "127.77.0.2", State: "listening"},
	}}); err != nil {
		t.Fatal(err)
	}
	rec.alive = true
	if err := env.Run(NewCmd, "status"); err != nil {
		t.Fatalf("status: %v", err)
	}
	if got := compact(env.Out.String()); !strings.Contains(got, `"host":"gpu1.hsulab.internal:5432"`) || !strings.Contains(got, `"state":"listening"`) {
		t.Fatalf("running agent's report not shown: %s", env.Out.String())
	}

	rec.alive = false
	env.Out.Reset()
	if err := env.Run(NewCmd, "status"); err != nil {
		t.Fatalf("status: %v", err)
	}
	if got := compact(env.Out.String()); !strings.Contains(got, `"reason":"agent_not_running"`) || strings.Contains(got, `"state":"listening"`) {
		t.Fatalf("stopped agent not reported: %s", env.Out.String())
	}
}

// The agent writes its report only when a port's state changes, and on a clean stop; an unchanged state is never written.
func TestAgentWritesReportOnlyOnChange(t *testing.T) {
	testEnv(t, &fakeConnect{}) // sets the config directory the report is written to
	path, err := configPath(portStateFileName)
	if err != nil {
		t.Fatal(err)
	}
	a := &portAgent{logger: slog.New(slog.NewTextHandler(io.Discard, nil)), workers: map[string]context.CancelFunc{}, states: map[string]portAgentState{}}
	a.states["m/5432"] = portAgentState{MachineID: "m", Machine: "gpu1", Port: 5432, State: "waiting", Reason: "starting"}
	a.flush(false)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("first state not written: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	a.flush(false)
	a.flush(false)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("unchanged state was written again: %v", err)
	}
	a.set("m/5432", portAgentState{MachineID: "m", Machine: "gpu1", Port: 5432, State: "listening"})
	a.flush(false)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("changed state not written: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	a.flush(true)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("clean stop must write the report: %v", err)
	}
}

// The agent's poll is a stat: connect-ports.json is reread only when its identity, size or time changed.
func TestPortFileChangeDetection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "connect-ports.json")
	if err := os.WriteFile(path, []byte("aaaa"), 0o600); err != nil {
		t.Fatal(err)
	}
	prev, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	cur, _ := os.Stat(path)
	if portFileChanged(prev, cur) {
		t.Fatal("unchanged file reported as changed")
	}
	if err := os.WriteFile(path, []byte("bbbbbbbb"), 0o600); err != nil {
		t.Fatal(err)
	}
	cur, _ = os.Stat(path)
	if !portFileChanged(prev, cur) {
		t.Fatal("size change not seen")
	}
	if err := os.WriteFile(path, []byte("cccccccc"), 0o600); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatal(err)
	}
	cur2, _ := os.Stat(path)
	if !portFileChanged(cur, cur2) {
		t.Fatal("time-only change not seen")
	}
	if !portFileChanged(nil, cur2) || portFileChanged(nil, nil) || !portFileChanged(cur2, nil) {
		t.Fatal("a missing file must count as a change only when it appears or disappears")
	}
}

// At the default log level a port that keeps failing writes nothing: the retry reasons are informational.
func TestPortAgentRetriesAreSilentAtDefaultLevel(t *testing.T) {
	d := &fakeDaemon{address: localapi.ConnectMachineAddress{Machine: "gpu1", Address: "127.77.0.2", Host: "gpu1.hsulab.internal"}}
	d.start(t)
	fakeAgentHost(t)
	fakeTunnel(t, false)
	var buf bytes.Buffer
	e := portEntry{MachineID: gpu1ID, Machine: "gpu1", Port: 5432}
	key := portKey(e)
	a := &portAgent{logger: logging.New(&buf, logging.DefaultLevel), workers: map[string]context.CancelFunc{}, states: map[string]portAgentState{key: {}}}
	for range 5 {
		a.attempt(context.Background(), key, e)
	}
	if buf.Len() != 0 {
		t.Fatalf("default level wrote during retries:\n%s", buf.String())
	}
}

// Without a device key the agent keeps the port waiting, names the reason, and still reports the address it was given.
func TestPortAgentWaitsWithoutDevice(t *testing.T) {
	d := &fakeDaemon{address: localapi.ConnectMachineAddress{Machine: "gpu1", Address: "127.77.0.2", Host: "gpu1.hsulab.internal"}}
	d.start(t)
	fakeTunnel(t, false)
	e := portEntry{MachineID: gpu1ID, Machine: "gpu1", Port: 5432}
	key := portKey(e)
	a := &portAgent{logger: slog.New(slog.NewTextHandler(io.Discard, nil)), workers: map[string]context.CancelFunc{}, states: map[string]portAgentState{key: {}}}
	if connected := a.attempt(context.Background(), key, e); connected {
		t.Fatal("reported connected without a device")
	}
	s := a.states[key]
	if s.State != "waiting" || s.Reason != "device_not_ready" || s.Address != "127.77.0.2" || s.Host != "gpu1.hsulab.internal" {
		t.Fatalf("state = %+v", s)
	}
}

// A port whose agent cannot reach hsulabd waits with that reason; hsulabd's answer is never guessed.
func TestPortAgentWaitsWithoutHsulabd(t *testing.T) {
	e := portEntry{MachineID: gpu1ID, Machine: "gpu1", Port: 5432}
	key := portKey(e)
	a := &portAgent{logger: slog.New(slog.NewTextHandler(io.Discard, nil)), workers: map[string]context.CancelFunc{}, states: map[string]portAgentState{key: {}}}
	// A listener that is closed before the call: hsulabd is not running.
	srv := httptest.NewServer(http.NotFoundHandler())
	addr := srv.Listener.Addr().String()
	srv.Close()
	saved := newDaemon
	newDaemon = func() *localapi.Client {
		return &localapi.Client{HTTP: &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			},
		}}}
	}
	t.Cleanup(func() { newDaemon = saved })
	a.attempt(context.Background(), key, e)
	if s := a.states[key]; s.State != "waiting" || s.Reason != "daemon_unavailable" {
		t.Fatalf("state = %+v", s)
	}
}

// When hsulabd cannot release the machine's name, `port rm` fails and keeps the port, so it can be run again.
func TestPortRmKeepsPortWhenReleaseFails(t *testing.T) {
	env := testEnv(t, &fakeConnect{})
	d := &fakeDaemon{address: localapi.ConnectMachineAddress{Machine: "gpu1", Address: "127.77.0.2", Host: "gpu1.hsulab.internal"}, releaseFails: true}
	d.start(t)
	fakeAgentHost(t)
	fakeTunnel(t, true)
	if err := env.Run(NewCmd, "port", "gpu1", "5432"); err != nil {
		t.Fatalf("port: %v", err)
	}
	if err := env.Run(NewCmd, "port", "rm", "gpu1", "5432"); err == nil {
		t.Fatal("rm succeeded although the name was not released")
	}
	if got := portsOnDisk(t); len(got) != 1 {
		t.Fatalf("port dropped although the release failed: %+v", got)
	}
}
