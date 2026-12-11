package route

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/ncku-hsulab/hsulab-cli/internal/agentunit"
	"github.com/ncku-hsulab/hsulab-cli/internal/logging"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

// recorder stands in for launchctl, systemctl and schtasks.
type recorder struct {
	mu    sync.Mutex
	calls []string
}

func (r *recorder) run(_ context.Context, name string, args ...string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	return nil
}

func (r *recorder) saw(call string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.calls {
		if c == call {
			return true
		}
	}
	return false
}

// fakeHost installs agents into a temporary home for goos.
func fakeHost(t *testing.T, goos string) (*agentHost, *recorder) {
	t.Helper()
	home := t.TempDir()
	rec := &recorder{}
	host := &agentHost{agentunit.Host{
		Goos: goos, Home: home, ConfigHome: filepath.Join(home, ".config"), LocalAppData: filepath.Join(home, "AppData", "Local"),
		UID: "501", User: `LAB\alice`, Exe: "/opt/hsulab bin/hsulab", Env: map[string]string{"HSULAB_CREDENTIAL_STORE": "file"}, Run: rec.run,
	}}
	saved := currentAgentHost
	currentAgentHost = func() (*agentHost, error) { return host, nil }
	t.Cleanup(func() { currentAgentHost = saved })
	return host, rec
}

func TestExposeServiceInstallsListsAndStops(t *testing.T) {
	listener, cidr := localListener(t)
	defer func() { _ = listener.Close() }()
	accept(listener)
	host, rec := fakeHost(t, "linux")
	portal := &fakePortal{network: cidr, probeOK: true, taken: map[string]bool{}}
	env := cmdtest.New(t, portal, nil)
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	if err := env.Run(NewServiceCmd, port, "--subdomain", "jupyter"); err != nil {
		t.Fatalf("service: %v\n%s", err, env.ErrOut)
	}
	if portal.created["lease"] != "service" {
		t.Fatalf("a service lease must be requested: %v", portal.created)
	}
	unitPath := filepath.Join(host.ConfigHome, "systemd", "user", "hsulab-expose-jupyter.service")
	unit, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	want := `ExecStart="/opt/hsulab bin/hsulab" "service" "agent" "--route" "` + fakeRouteID + `" "--hostname" "jupyter.int.hsulab.net"`
	if !strings.Contains(string(unit), want) || !strings.Contains(string(unit), `Environment="HSULAB_CREDENTIAL_STORE=file"`) ||
		!strings.Contains(string(unit), "Restart=on-failure") || !strings.Contains(string(unit), "WantedBy=default.target") {
		t.Fatalf("unit file:\n%s", unit)
	}
	if !rec.saw("systemctl --user enable --now hsulab-expose-jupyter.service") {
		t.Fatalf("the unit must be enabled and started: %v", rec.calls)
	}
	var result struct {
		Agent *agentUnit `json:"agent"`
		Lease string     `json:"lease"`
	}
	if err := json.Unmarshal(env.Out.Bytes(), &result); err != nil || result.Agent == nil || result.Agent.Path != unitPath || result.Lease != "service" {
		t.Fatalf("output: %s", env.Out)
	}
	assertApplied(t, portal, env.Out.Bytes())

	// list: this computer's service, with the Portal's last-seen time.
	if err := env.Run(NewServiceCmd, "list"); err != nil {
		t.Fatal(err)
	}
	var listed struct {
		Exposures []exposureView `json:"exposures"`
	}
	if err := json.Unmarshal(env.Out.Bytes(), &listed); err != nil || len(listed.Exposures) != 1 {
		t.Fatalf("list: %s", env.Out)
	}
	if e := listed.Exposures[0]; e.Kind != kindService || e.RouteFound == nil || !*e.RouteFound || e.Lease == nil || e.Lease.LastSeenAt == nil {
		t.Fatalf("list entry: %+v", e)
	}

	// stop asks first; --yes deletes the route and uninstalls the agent.
	if err := env.Run(NewServiceCmd, "stop", "jupyter"); err == nil || err.Code != "usage" {
		t.Fatalf("stop without a terminal must ask for --yes, got %v", err)
	}
	if err := env.Run(NewServiceCmd, "stop", "jupyter", "--yes"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, deleted := portal.state(); !deleted {
		t.Fatal("stop must delete the route")
	}
	if _, err := os.Stat(unitPath); !os.IsNotExist(err) {
		t.Fatal("stop must remove the unit file")
	}
	if !rec.saw("systemctl --user disable --now hsulab-expose-jupyter.service") {
		t.Fatalf("stop must disable the unit: %v", rec.calls)
	}
	if err := env.Run(NewServiceCmd, "stop", "jupyter", "--yes"); err == nil || err.Code != "not_found" {
		t.Fatalf("nothing left to stop, got %v", err)
	}
}

// The agent keeps reporting through Portal outages and removes itself once the route is
// deleted on the web; nothing local goes before that.
func TestExposeAgentUninstallsWhenTheRouteIsDeleted(t *testing.T) {
	fastLease(t)
	// Recovery is an info-level event: the agent writes it only when the level asks for routine events.
	t.Setenv(logging.EnvLevel, "info")
	host, rec := fakeHost(t, "darwin")
	portal := &fakePortal{network: "10.1.2.0/24", taken: map[string]bool{}, created: map[string]any{"hostnameLabel": "lab"}, failBeats: 2}
	env := cmdtest.New(t, portal, nil)
	target := exposeTarget{routeID: fakeRouteID, hostname: "lab.int.hsulab.net", host: netip.MustParseAddr("127.0.0.1"), port: 1}
	unit, err := host.install(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveRecord(exposeRecord{RouteID: fakeRouteID, Hostname: target.hostname, Kind: kindService, Agent: unit}); err != nil {
		t.Fatal(err)
	}
	if !rec.saw("launchctl bootstrap gui/501 " + unit.Path) {
		t.Fatalf("calls: %v", rec.calls)
	}
	stderr := &syncBuffer{}
	env.Factory.IOStreams.ErrOut = stderr
	// The agent writes to its capped log file (unit.Log) unless it runs without one; both are read here.
	output := func() string {
		data, _ := os.ReadFile(unit.Log)
		return stderr.String() + string(data)
	}
	done := make(chan *clierr.Error, 1)
	go func() {
		done <- env.RunContext(context.Background(), NewServiceCmd, "agent", "--route", fakeRouteID, "--hostname", target.hostname, "--host", "127.0.0.1", "--port", "1")
	}()
	eventually(t, "the agent to recover from failed reports", func() bool {
		_, _, beats, _ := portal.state()
		return beats >= 4 && strings.Contains(output(), "Reporting to the Portal again")
	})
	if _, err := os.Stat(unit.Path); err != nil {
		t.Fatal("the plist must stay while the route exists")
	}
	portal.mu.Lock()
	portal.gone = true
	portal.mu.Unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("agent must exit cleanly after removing itself: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("agent did not stop:\n%s", stderr)
	}
	if _, err := os.Stat(unit.Path); !os.IsNotExist(err) {
		t.Fatal("the agent must remove its plist")
	}
	if !rec.saw("launchctl bootout gui/501/net.hsulab.expose.lab") {
		t.Fatalf("the agent must unload itself: %v", rec.calls)
	}
	if records, _ := loadRecords(); len(records) != 0 {
		t.Fatalf("the record must go: %+v", records)
	}
	if !strings.Contains(output(), "deleted on the web; removing this agent") {
		t.Fatalf("log:\n%s", output())
	}
}

func TestAgentDefinitions(t *testing.T) {
	target := exposeTarget{routeID: fakeRouteID, hostname: "Lab_GPU.int.hsulab.net", host: netip.MustParseAddr("10.1.2.3"), port: 8888}

	mac, _ := fakeHost(t, "darwin")
	unit := mac.unitFor(target.hostname)
	plist, err := mac.definition(target, unit)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"<string>net.hsulab.expose.lab-gpu</string>", "<string>/opt/hsulab bin/hsulab</string>", "<string>" + fakeRouteID + "</string>",
		"<key>SuccessfulExit</key>\n    <false/>", "<key>RunAtLoad</key>", "<key>HSULAB_CREDENTIAL_STORE</key>",
	} {
		if !strings.Contains(string(plist), want) {
			t.Errorf("plist lacks %q:\n%s", want, plist)
		}
	}
	if unit.Path != filepath.Join(mac.Home, "Library", "LaunchAgents", "net.hsulab.expose.lab-gpu.plist") {
		t.Errorf("plist path %s", unit.Path)
	}
	// launchd discards the agent's output; the agent writes its own capped log file (rotlog).
	if !strings.Contains(string(plist), "<key>StandardOutPath</key>\n  <string>/dev/null</string>") {
		t.Errorf("plist must send stdout to /dev/null:\n%s", plist)
	}
	if !strings.Contains(string(plist), "<string>--log-file</string>\n    <string>"+unit.Log+"</string>") {
		t.Errorf("agent does not write its capped log:\n%s", plist)
	}

	win, _ := fakeHost(t, "windows")
	task := win.unitFor(target.hostname)
	raw, err := win.definition(target, task)
	if err != nil {
		t.Fatal(err)
	}
	if raw[0] != 0xFF || raw[1] != 0xFE {
		t.Fatal("task XML must be UTF-16LE with a byte-order mark")
	}
	words := make([]uint16, 0, len(raw)/2)
	for i := 2; i+1 < len(raw); i += 2 {
		words = append(words, uint16(raw[i])|uint16(raw[i+1])<<8)
	}
	xmlText := string(utf16.Decode(words))
	for _, want := range []string{
		`<UserId>LAB\alice</UserId>`, "<LogonType>InteractiveToken</LogonType>", "<RunLevel>LeastPrivilege</RunLevel>",
		"<Command>/opt/hsulab bin/hsulab</Command>", "service agent --route " + fakeRouteID, "--log-file", "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>",
	} {
		if !strings.Contains(xmlText, want) {
			t.Errorf("task XML lacks %q:\n%s", want, xmlText)
		}
	}
	if task.Name != `hsulab-expose-lab-gpu` {
		t.Errorf("task name %s", task.Name)
	}

	if got := agentunit.WindowsArg(`C:\Users\a b\log.txt`); got != `"C:\Users\a b\log.txt"` {
		t.Errorf("windowsArg: %s", got)
	}
	if got := agentunit.WindowsArg(`a"b\`); got != `"a\"b\\"` {
		t.Errorf("windowsArg quote: %s", got)
	}
	if got := agentunit.SystemdQuote("50%$HOME"); got != `"50%%$$HOME"` {
		t.Errorf("systemdQuote: %s", got)
	}
}

func TestAgentBackoff(t *testing.T) {
	errNetwork := &clierr.Error{Exit: clierr.ExitError, Code: "http_503"}
	errAuth := &clierr.Error{Exit: clierr.ExitAuth, Code: "session_ended"}
	if got := agentBackoff(errNetwork, 1); got != serviceHeartbeat/2 {
		t.Errorf("first network retry: %s", got)
	}
	if got := agentBackoff(errNetwork, 30); got.Minutes() != 10 {
		t.Errorf("network backoff limit: %s", got)
	}
	if got := agentBackoff(errAuth, 1); got.Minutes() != 1 {
		t.Errorf("first sign-in retry: %s", got)
	}
	if got := agentBackoff(errAuth, 30); got.Minutes() != 30 {
		t.Errorf("sign-in backoff limit: %s", got)
	}
}

// Task Scheduler refusing a standard user ends in one line that says what to do, and nothing is left behind.
func TestWindowsAgentAccessDenied(t *testing.T) {
	defer i18n.Set(i18n.English)()
	win, _ := fakeHost(t, "windows")
	win.Run = func(_ context.Context, name string, args ...string) error {
		return errors.New(name + " " + strings.Join(args, " ") + ": exit status 1: ERROR: Access is denied.")
	}
	target := exposeTarget{routeID: fakeRouteID, hostname: "notebook.int.hsulab.net", host: netip.MustParseAddr("10.1.2.3"), port: 8888}
	_, err := win.install(context.Background(), target)
	e := clierr.AsError(err)
	if e.Code != "agent_not_permitted" || !strings.Contains(e.Hint, "hsulab service 8888 --temporary") || strings.Contains(e.Message, "exit status") {
		t.Fatalf("got %+v", e)
	}
	if _, statErr := os.Stat(win.unitFor(target.hostname).Path); !os.IsNotExist(statErr) {
		t.Fatalf("task definition left behind: %v", statErr)
	}
	for _, text := range []string{"錯誤: 存取被拒。", "错误: 拒绝访问。"} {
		if !agentunit.AccessDenied(errors.New(text)) {
			t.Errorf("not recognized: %s", text)
		}
	}
}

// An agent created by an earlier release has a launchd definition that sends output to the legacy log and has no
// --log-file. Its own process rewrites that definition to this release's rendering, once; a missing definition (a
// hand-started agent) is not created.
func TestAgentRefreshesItsOwnLegacyDefinition(t *testing.T) {
	target := exposeTarget{routeID: fakeRouteID, hostname: "lab-gpu.int.hsulab.net", host: netip.MustParseAddr("10.1.2.3"), port: 8888}
	mac, _ := fakeHost(t, "darwin")
	unit := mac.unitFor(target.hostname)

	if changed, err := refreshOwnDefinition(target); err != nil || changed {
		t.Fatalf("no definition: changed=%v err=%v", changed, err)
	}
	if _, err := os.Stat(unit.Path); !os.IsNotExist(err) {
		t.Fatal("a definition was created for a hand-started agent")
	}

	legacy := []byte("<plist><dict><key>StandardOutPath</key><string>" + unit.Log + "</string></dict></plist>\n")
	if err := os.MkdirAll(filepath.Dir(unit.Path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unit.Path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	if changed, err := refreshOwnDefinition(target); err != nil || !changed {
		t.Fatalf("legacy definition: changed=%v err=%v", changed, err)
	}
	got, _ := os.ReadFile(unit.Path)
	want, err := mac.definition(target, unit)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("definition not rewritten to this release's rendering:\n%s", got)
	}
	if !strings.Contains(string(got), "<string>--log-file</string>") || !strings.Contains(string(got), "<string>/dev/null</string>") {
		t.Fatalf("rewritten definition lacks the capped log:\n%s", got)
	}
	if changed, err := refreshOwnDefinition(target); err != nil || changed {
		t.Fatalf("second refresh: changed=%v err=%v; want no-op", changed, err)
	}
}
