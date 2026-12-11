package agentunit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type calls struct{ list []string }

func (c *calls) run(_ context.Context, name string, args ...string) error {
	c.list = append(c.list, name+" "+strings.Join(args, " "))
	return nil
}

func fakeHost(t *testing.T, goos string) (*Host, *calls) {
	t.Helper()
	home := t.TempDir()
	rec := &calls{}
	return &Host{
		Goos: goos, Home: home, ConfigHome: filepath.Join(home, ".config"), LocalAppData: filepath.Join(home, "AppData", "Local"),
		UID: "501", User: `LAB\alice`, Exe: "/opt/hsulab bin/hsulab", Env: map[string]string{"HSULAB_CREDENTIAL_STORE": "file"}, Run: rec.run,
	}, rec
}

var portsSpec = Spec{Kind: "connect", Label: "ports", Description: "hsulab connect port", Args: []string{"connect", "ports-agent"}}

// The naming is the same on every platform, and the route agents keep the names they had before the shared installer.
func TestUnitNamesPerPlatform(t *testing.T) {
	for goos, want := range map[string]struct{ name, path string }{
		"darwin":  {"net.hsulab.connect.ports", filepath.Join("Library", "LaunchAgents", "net.hsulab.connect.ports.plist")},
		"linux":   {"hsulab-connect-ports.service", filepath.Join("systemd", "user", "hsulab-connect-ports.service")},
		"windows": {"hsulab-connect-ports", filepath.Join("hsulab", "agents", "connect-ports.xml")},
	} {
		h, _ := fakeHost(t, goos)
		unit := h.UnitFor(portsSpec)
		if unit.Name != want.name || !strings.HasSuffix(unit.Path, want.path) {
			t.Errorf("%s: unit %+v", goos, unit)
		}
	}
	h, _ := fakeHost(t, "darwin")
	if got := h.UnitFor(Spec{Kind: "expose", Label: "lab-gpu"}).Name; got != "net.hsulab.expose.lab-gpu" {
		t.Errorf("route agent renamed: %s", got)
	}
}

// Only platforms with a log file get --log-file; systemd output goes to journald.
func TestDefinitionArgumentsAndLog(t *testing.T) {
	mac, _ := fakeHost(t, "darwin")
	plist, err := mac.Definition(portsSpec, mac.UnitFor(portsSpec))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<string>connect</string>", "<string>ports-agent</string>", "<string>--log-file</string>", "<key>RunAtLoad</key>"} {
		if !strings.Contains(string(plist), want) {
			t.Errorf("plist lacks %s:\n%s", want, plist)
		}
	}
	lin, _ := fakeHost(t, "linux")
	unit, err := lin.Definition(portsSpec, lin.UnitFor(portsSpec))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(unit), "--log-file") || !strings.Contains(string(unit), `ExecStart="/opt/hsulab bin/hsulab" "connect" "ports-agent"`) {
		t.Errorf("systemd unit:\n%s", unit)
	}
}

// Install writes the definition and starts it; a second install is refused and changes nothing; Ensure repairs a
// missing start without rewriting an identical definition; Uninstall removes the definition.
func TestInstallEnsureUninstall(t *testing.T) {
	h, rec := fakeHost(t, "linux")
	unit, err := h.Install(context.Background(), portsSpec)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if !rec.has("systemctl --user enable --now " + unit.Name) {
		t.Fatalf("not started: %v", rec.list)
	}
	if _, err := h.Install(context.Background(), portsSpec); !errors.Is(err, ErrInstalled) {
		t.Fatalf("second install: %v", err)
	}
	rec.list = nil
	if _, err := h.Ensure(context.Background(), portsSpec); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	if len(rec.list) != 1 || rec.list[0] != "systemctl --user is-active --quiet "+unit.Name {
		// The recorder reports every command as successful, so the agent counts as running: nothing else runs.
		t.Fatalf("ensure ran %v", rec.list)
	}
	if err := h.Uninstall(context.Background(), unit, false); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if _, err := os.Stat(unit.Path); !os.IsNotExist(err) {
		t.Fatalf("definition left behind: %v", err)
	}
}

// An agent without a definition is installed by Ensure.
func TestEnsureInstallsMissingAgent(t *testing.T) {
	h, rec := fakeHost(t, "darwin")
	unit, err := h.Ensure(context.Background(), portsSpec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(unit.Path); err != nil {
		t.Fatalf("definition not written: %v", err)
	}
	if !rec.has("launchctl bootstrap gui/501 " + unit.Path) {
		t.Fatalf("not bootstrapped: %v", rec.list)
	}
}

// Refresh reports a definition that is already current as unchanged, and leaves a missing one alone.
func TestRefreshOnlyTouchesExistingDefinitions(t *testing.T) {
	h, _ := fakeHost(t, "linux")
	if changed, err := h.Refresh(portsSpec); err != nil || changed {
		t.Fatalf("missing definition: %v %v", changed, err)
	}
	if _, err := h.Install(context.Background(), portsSpec); err != nil {
		t.Fatal(err)
	}
	if changed, err := h.Refresh(portsSpec); err != nil || changed {
		t.Fatalf("current definition: %v %v", changed, err)
	}
}

func (c *calls) has(call string) bool {
	for _, x := range c.list {
		if x == call {
			return true
		}
	}
	return false
}

// Alive asks the service manager and reads nothing from disk. It is true only for the state each manager calls running.
func TestAliveReadsServiceManagerState(t *testing.T) {
	for _, tc := range []struct {
		goos   string
		out    string
		err    error
		expect bool
	}{
		{"darwin", "\tstate = running\n", nil, true},
		{"darwin", "\tstate = waiting\n", nil, false},
		{"darwin", "", errors.New("could not find service"), false},
		{"linux", "active\n", nil, true},
		{"linux", "inactive\n", errors.New("exit 3"), false},
		{"windows", "Running\r\n", nil, true},
		{"windows", "Ready\r\n", nil, false},
	} {
		h, _ := fakeHost(t, tc.goos)
		var asked []string
		h.Query = func(_ context.Context, name string, args ...string) ([]byte, error) {
			asked = append(asked, name)
			return []byte(tc.out), tc.err
		}
		if got := h.Alive(context.Background(), h.UnitFor(portsSpec)); got != tc.expect {
			t.Errorf("%s %q: Alive = %v, want %v (asked %v)", tc.goos, tc.out, got, tc.expect, asked)
		}
		if len(asked) != 1 {
			t.Errorf("%s: a status check runs one query, got %v", tc.goos, asked)
		}
	}
}
