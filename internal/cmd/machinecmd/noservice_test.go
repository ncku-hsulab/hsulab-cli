package machinecmd

import (
	"context"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

func stubEuid(t *testing.T, id int) {
	t.Helper()
	prev := euid
	euid = func() int { return id }
	t.Cleanup(func() { euid = prev })
}

func TestNoServiceIsOnlyForTheAutomationAccountAsRoot(t *testing.T) {
	stubEuid(t, 0)
	for _, tc := range []struct {
		name       string
		req        addRequest
		automation bool
		root       bool
		code       string
	}{
		{"off", addRequest{}, false, false, ""},
		{"normal account", addRequest{noService: true}, false, true, "usage"},
		{"automation as root", addRequest{noService: true}, true, true, ""},
		{"with --ssh", addRequest{noService: true, target: "me@gpu1"}, true, true, "usage"},
		{"with --code", addRequest{noService: true, code: true}, true, true, "usage"},
		{"not root", addRequest{noService: true}, true, false, "not_elevated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.root {
				stubEuid(t, 0)
			} else {
				stubEuid(t, 1000)
			}
			err := checkNoService(tc.req, tc.automation)
			if runtime.GOOS == "windows" && tc.req.noService && tc.automation && tc.code == "" {
				tc.code = "not_elevated" // hsulabd runs as a Windows service only
			}
			if tc.code == "" {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				return
			}
			ce := clierr.AsError(err)
			if ce == nil || ce.Code != tc.code {
				t.Fatalf("err = %v, want %s", err, tc.code)
			}
		})
	}
}

func TestNoServiceWithoutAutomationEnvFailsBeforeAnyChange(t *testing.T) {
	t.Setenv("HSULAB_AUTOMATION_KEY", "")
	t.Setenv("HSULAB_AUTOMATION_USER", "")
	calls := stubSudo(t, trueCmd)
	streams, _, _, _ := iostreams.Test()
	err := runAdd(context.Background(), &cmdutil.Factory{IOStreams: streams}, addRequest{noService: true, kind: "PERSONAL", yes: true})
	if ce := clierr.AsError(err); ce == nil || ce.Code != "usage" || !strings.Contains(ce.Message, "--no-service") {
		t.Fatalf("err = %v", err)
	}
	if len(*calls) != 0 {
		t.Fatalf("ran %v", *calls)
	}
}

func TestNoServiceRunnerNeverInstallsOrRemovesTheDaemon(t *testing.T) {
	stubEuid(t, 0)
	var ran [][]string
	prev := rootCommand
	rootCommand = func(ctx context.Context, exe string, args ...string) *exec.Cmd {
		ran = append(ran, append([]string{exe}, args...))
		return exec.CommandContext(ctx, "true")
	}
	t.Cleanup(func() { rootCommand = prev })
	sudo := stubSudo(t, trueCmd)
	streams, _, _, errOut := iostreams.Test()
	l := &localRunner{exe: "/usr/local/bin/hsulab", streams: streams, noService: true}
	for _, step := range []string{remoteInstall, remoteUninstall} {
		if _, err := l.Run(context.Background(), "", step, nil, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.checkDaemon(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(ran) != 1 || strings.Join(ran[0], " ") != "/usr/local/bin/hsulab daemon identity" {
		t.Fatalf("ran %v", ran)
	}
	if len(*sudo) != 0 || l.installed || errOut.Len() != 0 {
		t.Fatalf("sudo %v, installed %v, status %q", *sudo, l.installed, errOut)
	}
}

func TestRootRunsDaemonStepsWithoutSudo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix only")
	}
	stubEuid(t, 0)
	var ran []string
	prev := rootCommand
	rootCommand = func(ctx context.Context, exe string, args ...string) *exec.Cmd {
		ran = append([]string{exe}, args...)
		return exec.CommandContext(ctx, "false")
	}
	t.Cleanup(func() { rootCommand = prev })
	sudo := stubSudo(t, trueCmd)
	streams, _, _, _ := iostreams.Test()
	l := &localRunner{exe: "/bin/hsulab", streams: streams, noService: true}
	err := l.checkDaemon(context.Background())
	if ce := clierr.AsError(err); ce == nil || ce.Code != "daemon_not_running" || ce.Hint == "" {
		t.Fatalf("err = %v", err)
	}
	if len(*sudo) != 0 || strings.Join(ran, " ") != "/bin/hsulab daemon identity" {
		t.Fatalf("sudo %v, ran %v", *sudo, ran)
	}
}
