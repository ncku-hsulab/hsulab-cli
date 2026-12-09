//go:build !windows

package machinecmd

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/build"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// stubStatus makes this computer's hsulabd answer with st for one test.
func stubStatus(t *testing.T, st localapi.Status, up bool) {
	t.Helper()
	prev := localStatus
	localStatus = func(context.Context) (localapi.Status, bool) { return st, up }
	t.Cleanup(func() { localStatus = prev })
}

// argvTail is the hsulab arguments of a recorded sudo call (after the executable).
func argvTail(call []string) string {
	s := strings.Join(call, " ")
	_, tail, _ := strings.Cut(s, "/bin/hsulab ")
	return tail
}

// An hsulabd of this version that already runs is used, and a failed enrollment must not remove it.
func TestLocalInstallUsesTheRunningDaemonOfThisVersion(t *testing.T) {
	stubStatus(t, localapi.Status{DaemonVersion: build.Version}, true)
	calls := stubSudo(t, trueCmd)
	streams, _, _, _ := iostreams.Test()
	l := &localRunner{exe: "/bin/hsulab", streams: streams}
	if _, err := l.Run(context.Background(), "", remoteInstall, nil, true); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 0 || l.installedThisRun() {
		t.Fatalf("nothing may be installed: calls %v installed %v", *calls, l.installedThisRun())
	}
}

// The user's Mac: an older, unenrolled hsulabd runs. Installing over it failed ("already exists"); it is replaced.
func TestLocalInstallReplacesAnOlderUnenrolledDaemon(t *testing.T) {
	stubStatus(t, localapi.Status{DaemonVersion: "v0.1.5"}, true)
	calls := stubSudo(t, trueCmd)
	streams, _, _, errOut := iostreams.Test()
	l := &localRunner{exe: "/bin/hsulab", streams: streams}
	if _, err := l.Run(context.Background(), "", remoteInstall, nil, true); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 2 || argvTail((*calls)[0]) != "daemon uninstall --yes --purge" || argvTail((*calls)[1]) != "daemon install --yes" {
		t.Fatalf("calls %v", *calls)
	}
	if !l.installedThisRun() || !strings.Contains(errOut.String(), "v0.1.5") {
		t.Fatalf("installed %v, stderr %q", l.installedThisRun(), errOut)
	}
}

func TestLocalInstallStopsOnAnEnrolledComputer(t *testing.T) {
	stubStatus(t, localapi.Status{DaemonVersion: "v0.1.5", MachineID: "c0663a47-cb60-4893-9f5a-e7d9236ea2f4"}, true)
	calls := stubSudo(t, trueCmd)
	streams, _, _, _ := iostreams.Test()
	l := &localRunner{exe: "/bin/hsulab", streams: streams}
	_, err := l.Run(context.Background(), "", remoteInstall, nil, true)
	if e := clierr.AsError(err); e.Code != "already_enrolled" || e.Exit != clierr.ExitConflict {
		t.Fatalf("got %v", err)
	}
	if len(*calls) != 0 {
		t.Fatalf("an enrolled computer must not be touched: %v", *calls)
	}
}

// Installed but not answering: the install says "already exists"; the old one is removed and the install retried.
func TestLocalInstallReplacesAStoppedDaemon(t *testing.T) {
	stubStatus(t, localapi.Status{}, false)
	n := 0
	calls := stubSudo(t, func(ctx context.Context) *exec.Cmd {
		n++
		if n == 1 {
			return exec.CommandContext(ctx, "sh", "-c", "echo 'error: /usr/local/libexec/hsulabd/hsulab already exists; run `hsulab daemon uninstall` first' >&2; exit 1")
		}
		return exec.CommandContext(ctx, "true")
	})
	streams, _, _, _ := iostreams.Test()
	l := &localRunner{exe: "/bin/hsulab", streams: streams}
	if _, err := l.Run(context.Background(), "", remoteInstall, nil, true); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 3 || argvTail((*calls)[1]) != "daemon uninstall --yes --purge" || argvTail((*calls)[2]) != "daemon install --yes" {
		t.Fatalf("calls %v", *calls)
	}
}

// The reported error was "Couldn't install hsulabd on" and "exit status 1": the step's own words must show.
func TestLocalInstallFailureShowsWhatTheStepSaid(t *testing.T) {
	stubStatus(t, localapi.Status{}, false)
	stubSudo(t, func(ctx context.Context) *exec.Cmd {
		return exec.CommandContext(ctx, "sh", "-c", "echo 'Password:' >&2; echo 'error: launchctl bootstrap system: Input/output error' >&2; exit 1")
	})
	streams, _, _, _ := iostreams.Test()
	l := &localRunner{exe: "/bin/hsulab", streams: streams}
	err := installBinary(context.Background(), l, "")
	msg := clierr.AsError(err).Error()
	if !strings.Contains(msg, "launchctl bootstrap system: Input/output error") || strings.Contains(msg, "exit status") || strings.Contains(msg, " on :") {
		t.Fatalf("message %q", msg)
	}
	if !strings.Contains(msg, "這台電腦") && !strings.Contains(msg, "this computer") {
		t.Fatalf("the local target must be named: %q", msg)
	}
}

// Under `sudo hsulab connect machine add` the steps go to the root helper: no second sudo, no "sudo will ask" line.
func TestLocalRunnerUsesTheRootHelperUnderSudo(t *testing.T) {
	stubStatus(t, localapi.Status{}, false)
	calls := stubSudo(t, trueCmd)
	var ran [][]string
	prevRoot := rootCommand
	rootCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		ran = append(ran, args)
		if len(args) > 1 && args[1] == "identity" {
			return exec.CommandContext(ctx, "echo", `{"machineKeyId":"k"}`)
		}
		return exec.CommandContext(ctx, "cat")
	}
	t.Cleanup(func() { rootCommand = prevRoot })

	helper := startTestHelper(t)
	streams, _, _, errOut := iostreams.Test()
	l := &localRunner{exe: "/bin/hsulab", streams: streams, helper: helper}
	if _, err := l.Run(context.Background(), "", remoteInstall, nil, true); err != nil {
		t.Fatal(err)
	}
	out, err := l.Run(context.Background(), "", remoteIdentity, nil, false)
	if err != nil || !strings.Contains(string(out), "machineKeyId") {
		t.Fatalf("identity %q %v", out, err)
	}
	echo, err := l.Run(context.Background(), "", remoteGenesis, []byte(`{"envelope":1}`), false)
	if err != nil || string(echo) != `{"envelope":1}` {
		t.Fatalf("genesis stdin must reach the root step: %q %v", echo, err)
	}
	if len(*calls) != 0 {
		t.Fatalf("no second sudo under sudo: %v", *calls)
	}
	if strings.Contains(errOut.String(), "sudo") {
		t.Fatalf("no sudo notice under sudo: %q", errOut)
	}
	if len(ran) != 3 || strings.Join(ran[0], " ") != "daemon install --yes" {
		t.Fatalf("root steps %v", ran)
	}
	if !l.installedThisRun() {
		t.Fatal("the helper's install counts as this run's")
	}
}

// startTestHelper serves the helper protocol in-process over pipes, as the root parent does.
func startTestHelper(t *testing.T) *rootHelper {
	t.Helper()
	reqR, reqW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	ansR, ansW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveRootHelper(context.Background(), "/bin/hsulab", reqR, ansW)
	}()
	t.Cleanup(func() {
		_ = reqW.Close()
		<-done
		_ = reqR.Close()
		_ = ansW.Close()
		_ = ansR.Close()
	})
	return &rootHelper{enc: json.NewEncoder(reqW), dec: json.NewDecoder(ansR)}
}

// The helper runs nothing but the fixed daemon steps as root.
func TestRootHelperRefusesOtherCommands(t *testing.T) {
	var ran int
	prevRoot := rootCommand
	rootCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		ran++
		return exec.CommandContext(ctx, "true")
	}
	t.Cleanup(func() { rootCommand = prevRoot })
	h := startTestHelper(t)
	for _, args := range [][]string{
		{"daemon", "run"},
		{"daemon", "install", "--yes", "--portal", "file:///etc/passwd"},
		{"sh", "-c", "id"},
		{"daemon", "genesis", "--file", "/etc/shadow"},
	} {
		if _, err := h.run(args, nil); err == nil || !strings.Contains(err.Error(), "not an allowed step") {
			t.Errorf("%v: got %v", args, err)
		}
	}
	if _, err := h.run([]string{"daemon", "install", "--yes", "--portal", "https://portal.example.edu"}, nil); err != nil {
		t.Fatal(err)
	}
	if ran != 1 {
		t.Fatalf("ran %d root steps, want only the allowed one", ran)
	}
}

func TestOwnerEnvIsThePersons(t *testing.T) {
	t.Setenv("HSULAB_CONNECT", "http://connect:8080/api/v1")
	env := strings.Join(ownerEnv([]string{"HOME=/var/root", "USER=root", "LOGNAME=root", "SUDO_USER=ada", "SUDO_UID=501", "PATH=/usr/bin", "TERM=xterm"},
		ownerAccount{name: "ada", home: "/Users/ada"}, "3,4"), "\n")
	for _, want := range []string{"HOME=/Users/ada", "USER=ada", "LOGNAME=ada", "PATH=/usr/bin", "TERM=xterm", "HSULAB_CONNECT=http://connect:8080/api/v1", rootHelperEnv + "=3,4"} {
		if !strings.Contains(env, want) {
			t.Errorf("env lacks %s:\n%s", want, env)
		}
	}
	for _, gone := range []string{"/var/root", "USER=root", "SUDO_"} {
		if strings.Contains(env, gone) {
			t.Errorf("env keeps %s:\n%s", gone, env)
		}
	}
}
