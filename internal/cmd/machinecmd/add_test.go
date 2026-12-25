package machinecmd

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/daemoncmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/config"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// stubSudo replaces sudoCommand for one test. The stand-in runs its own command and records the arguments.
func stubSudo(t *testing.T, standIn func(ctx context.Context) *exec.Cmd) *[][]string {
	t.Helper()
	var calls [][]string
	prev := sudoCommand
	sudoCommand = func(ctx context.Context, args ...string) *exec.Cmd {
		calls = append(calls, args)
		return standIn(ctx)
	}
	t.Cleanup(func() { sudoCommand = prev })
	return &calls
}

func trueCmd(ctx context.Context) *exec.Cmd { return exec.CommandContext(ctx, "true") }

func TestLocalRunnerBuildsSudoReexecArguments(t *testing.T) {
	// The effective Connect settings must reach the root child: sudo resets the environment.
	t.Setenv("HSULAB_CONNECT", "http://connect-api:8080/api/v1")
	t.Setenv("HSULAB_PORTAL", "https://portal.hsulab.net")
	calls := stubSudo(t, trueCmd)
	streams, _, _, errOut := iostreams.Test()
	l := &localRunner{exe: "/usr/local/bin/hsulab", streams: streams}
	if _, err := l.Run(context.Background(), "", remoteInstall, nil, true); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Run(context.Background(), "", remoteIdentity, nil, false); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 2 {
		t.Fatalf("sudo calls %v", *calls)
	}
	install := strings.Join((*calls)[0], " ")
	identity := strings.Join((*calls)[1], " ")
	if !strings.HasPrefix(install, "-- env ") || !strings.HasSuffix(install, " /usr/local/bin/hsulab daemon install --yes") {
		t.Fatalf("install argv %q", install)
	}
	if !strings.HasSuffix(identity, " /usr/local/bin/hsulab daemon identity") {
		t.Fatalf("identity argv %q", identity)
	}
	for _, want := range []string{"HSULAB_CONNECT=http://connect-api:8080/api/v1", "HSULAB_PORTAL=https://portal.hsulab.net", "HSULAB_CONFIG_DIR="} {
		if !strings.Contains(install, want) {
			t.Errorf("sudo argv lacks %s: %q", want, install)
		}
	}
	if !l.installed {
		t.Error("a successful install must be recorded for rollback")
	}
	if n := strings.Count(errOut.String(), "安裝 hsulabd 需要系統管理員權限"); n != 1 {
		t.Errorf("the rights line must be printed once before the first sudo, printed %d times", n)
	}
}

func TestLocalRunnerPassesGenesisOnStdin(t *testing.T) {
	stubSudo(t, func(ctx context.Context) *exec.Cmd { return exec.CommandContext(ctx, "cat") })
	streams, _, _, _ := iostreams.Test()
	l := &localRunner{exe: "/bin/hsulab", streams: streams}
	out, err := l.Run(context.Background(), "", remoteGenesis, []byte(`{"envelope":1}`), false)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != `{"envelope":1}` {
		t.Fatalf("stdin not forwarded: %q", out)
	}
}

func TestLocalRunnerCtrlCAtSudoLeavesNothingInstalled(t *testing.T) {
	stubSudo(t, trueCmd)
	streams, _, _, _ := iostreams.Test()
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Ctrl-C arrives while sudo asks for the password
	l := &localRunner{exe: "/bin/hsulab", streams: streams}
	_, err := l.Run(ctx, "", remoteInstall, nil, true)
	var ce *clierr.Error
	if !errors.As(err, &ce) || ce.Code != "canceled" {
		t.Fatalf("got %v, want a canceled error", err)
	}
	if l.installed {
		t.Fatal("a canceled install must not be recorded as installed")
	}
}

func TestLocalRunnerSudoFailureNamesTheCause(t *testing.T) {
	stubSudo(t, func(ctx context.Context) *exec.Cmd {
		return exec.CommandContext(ctx, "sh", "-c", "echo 'daemon: keychain locked' >&2; exit 1")
	})
	streams, _, _, _ := iostreams.Test()
	l := &localRunner{exe: "/bin/hsulab", streams: streams}
	_, err := l.Run(context.Background(), "", remoteIdentity, nil, false)
	var ce *clierr.Error
	if !errors.As(err, &ce) || ce.Code != "sudo_failed" || !strings.Contains(ce.Message, "keychain locked") {
		t.Fatalf("got %v", err)
	}
}

func TestLocalDaemonArgsMapsEveryTemplate(t *testing.T) {
	for cmd, want := range map[string]string{
		remoteInstall:   "daemon install --yes",
		remoteIdentity:  "daemon identity",
		remoteGenesis:   "daemon genesis --file -",
		remoteUninstall: "daemon uninstall --yes --purge",
	} {
		args, err := localDaemonArgs(cmd)
		if err != nil || strings.Join(args, " ") != want {
			t.Errorf("%q: got %v, %v; want %q", cmd, args, err, want)
		}
	}
	if _, err := localDaemonArgs("rm -rf /"); err == nil {
		t.Error("unknown commands must be refused")
	}
}

// rollbackRecorder counts rollbacks and records the names attempted.
type rollbackRecorder struct {
	rollbacks int
	failRB    bool
	attempts  []string
}

func (r *rollbackRecorder) rollback(context.Context) error {
	r.rollbacks++
	if r.failRB {
		return errors.New("uninstall failed")
	}
	return nil
}

func conflict() error {
	return &clierr.Error{Exit: clierr.ExitConflict, Code: "machine_name_taken", Message: "a machine with this name exists"}
}

func TestEnrollWithNamesRetriesTakenNamesWithFreeSuffixes(t *testing.T) {
	streams, _, _, _ := iostreams.Test()
	rec := &rollbackRecorder{}
	plan := namePlan{
		chooser:  newNameChooser(streams, true, nil),
		def:      "gpu1",
		rollback: rec.rollback,
		attempt: func(_ context.Context, name string) (enrollResult, error) {
			rec.attempts = append(rec.attempts, name)
			if name == "gpu1-3" {
				return enrollResult{Name: name}, nil
			}
			return enrollResult{installed: true}, conflict() // approval- or enrollment-time rejection
		},
	}
	res, err := enrollWithNames(context.Background(), plan)
	if err != nil || res.Name != "gpu1-3" {
		t.Fatalf("got %+v, %v", res, err)
	}
	if strings.Join(rec.attempts, ",") != "gpu1,gpu1-2,gpu1-3" {
		t.Fatalf("attempts %v", rec.attempts)
	}
	if rec.rollbacks != 2 {
		t.Fatalf("each rejected attempt that installed must roll back, got %d", rec.rollbacks)
	}
}

func TestEnrollWithNamesExplicitTakenNameSuggestsSuffixWithoutPrompt(t *testing.T) {
	streams, _, _, _ := iostreams.Test() // no terminal: no silent renaming of an explicit name
	rec := &rollbackRecorder{}
	plan := namePlan{
		chooser: newNameChooser(streams, false, nil), explicit: "gpu1", rollback: rec.rollback,
		attempt: func(_ context.Context, name string) (enrollResult, error) {
			rec.attempts = append(rec.attempts, name)
			return enrollResult{}, conflict()
		},
	}
	_, err := enrollWithNames(context.Background(), plan)
	var ce *clierr.Error
	if !errors.As(err, &ce) || !strings.Contains(ce.Message, "--name gpu1-2") {
		t.Fatalf("got %v, want a suggestion of --name gpu1-2", err)
	}
	if len(rec.attempts) != 1 {
		t.Fatalf("an explicit name must not be retried silently: %v", rec.attempts)
	}
}

func TestEnrollWithNamesCancelRollsBackTheInstall(t *testing.T) {
	streams, _, _, errOut := iostreams.Test()
	rec := &rollbackRecorder{}
	ctx, cancel := context.WithCancel(context.Background())
	plan := namePlan{
		chooser: newNameChooser(streams, true, nil), def: "gpu1", rollback: rec.rollback,
		attempt: func(_ context.Context, _ string) (enrollResult, error) {
			cancel()
			return enrollResult{installed: true}, errCanceled
		},
	}
	_, err := enrollWithNames(ctx, plan)
	var ce *clierr.Error
	if !errors.As(err, &ce) || ce.Code != "canceled" || rec.rollbacks != 1 {
		t.Fatalf("got %v, rollbacks %d", err, rec.rollbacks)
	}
	if !strings.Contains(errOut.String(), "已取消，已移除剛安裝的 hsulabd。") {
		t.Fatalf("status %q", errOut.String())
	}
}

func TestEnrollWithNamesFailureAfterInstallRollsBack(t *testing.T) {
	streams, _, _, _ := iostreams.Test()
	rec := &rollbackRecorder{}
	boom := errors.New("genesis refused")
	plan := namePlan{
		chooser: newNameChooser(streams, true, nil), def: "gpu1", rollback: rec.rollback,
		attempt: func(_ context.Context, _ string) (enrollResult, error) { return enrollResult{installed: true}, boom },
	}
	if _, err := enrollWithNames(context.Background(), plan); !errors.Is(err, boom) || rec.rollbacks != 1 {
		t.Fatalf("got %v, rollbacks %d", err, rec.rollbacks)
	}
}

// After Connect approved the machine, a failed or canceled run says what to remove, and never that nothing changed.
func TestEnrollWithNamesNamesTheMachineConnectHolds(t *testing.T) {
	boom := errors.New("genesis refused")
	for name, tc := range map[string]struct {
		registered, installed, cancel bool
		want                          string
	}{
		"failed":                 {true, true, false, "加入失敗，已移除剛安裝的 hsulabd。\nConnect 已登記 gpu1，請先在 Portal 移除這台機器再重試。\n"},
		"canceled":               {true, false, true, "Connect 已登記 gpu1，請先在 Portal 移除這台機器再重試。\n"},
		"failed before approval": {false, true, false, "加入失敗，已移除剛安裝的 hsulabd。\n"},
	} {
		t.Run(name, func(t *testing.T) {
			streams, _, _, errOut := iostreams.Test()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			_, err := enrollWithNames(ctx, namePlan{
				chooser: newNameChooser(streams, true, nil), explicit: "gpu1", rollback: (&rollbackRecorder{}).rollback,
				attempt: func(context.Context, string) (enrollResult, error) {
					if tc.cancel {
						cancel()
					}
					return enrollResult{Name: "gpu1", registered: tc.registered, installed: tc.installed}, boom
				},
			})
			if err == nil || errOut.String() != tc.want {
				t.Fatalf("%v, status %q", err, errOut.String())
			}
		})
	}
}

func TestEnrollWithNamesReportsFailedRollbackWithTheNextStep(t *testing.T) {
	streams, _, _, _ := iostreams.Test()
	rec := &rollbackRecorder{failRB: true}
	plan := namePlan{
		chooser: newNameChooser(streams, true, nil), def: "gpu1", rollback: rec.rollback,
		attempt: func(_ context.Context, _ string) (enrollResult, error) {
			return enrollResult{installed: true}, errors.New("x")
		},
	}
	_, err := enrollWithNames(context.Background(), plan)
	var ce *clierr.Error
	if !errors.As(err, &ce) || ce.Code != "rollback_failed" || !strings.Contains(ce.Hint, "daemon uninstall --purge") {
		t.Fatalf("got %v", err)
	}
}

func TestRunAddRejectsInvalidNameBeforeAnyWork(t *testing.T) {
	streams, _, _, _ := iostreams.Test()
	f := &cmdutil.Factory{IOStreams: streams} // no auth, HTTP or config: touching them would panic
	err := runAdd(context.Background(), f, addRequest{name: "Bad_Name", kind: "PERSONAL"})
	var ce *clierr.Error
	if !errors.As(err, &ce) || ce.Exit != clierr.ExitUsage || !strings.Contains(ce.Message, "只能使用小寫") {
		t.Fatalf("got %v", err)
	}
}

func TestRunAddRejectsJoinSecretWithoutLab(t *testing.T) {
	streams, _, _, _ := iostreams.Test()
	err := runAdd(context.Background(), &cmdutil.Factory{IOStreams: streams}, addRequest{kind: "PERSONAL", joinSecret: "s"})
	if err == nil || !strings.Contains(err.Error(), "LAB") {
		t.Fatalf("got %v", err)
	}
}

func TestCheckLocalPrivilegesWithoutATerminalStopsBeforeChanges(t *testing.T) {
	if runtimeEuidRoot() {
		t.Skip("running as root: no privilege check needed")
	}
	streams, _, _, _ := iostreams.Test()
	err := checkLocalPrivileges(streams)
	var ce *clierr.Error
	if !errors.As(err, &ce) || ce.Code != "not_elevated" || !strings.Contains(ce.Hint, "--ssh") {
		t.Fatalf("got %v", err)
	}
}

func TestPromptSSHTargetReasksUntilValid(t *testing.T) {
	t.Setenv("CI", "")
	t.Setenv("HSULAB_NO_TTY", "")
	streams, feed := iostreams.NewFeeder()
	defer feed.End()
	type result struct {
		got string
		err error
	}
	done := make(chan result, 1)
	go func() {
		got, err := promptSSHTarget(context.Background(), streams)
		done <- result{got, err}
	}()
	if err := feed.Answer("SSH 目標", "not a target"); err != nil {
		t.Fatal(err)
	}
	if err := feed.Answer("SSH 目標", "ops@gpu1.example.edu"); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil || r.got != "ops@gpu1.example.edu" {
		t.Fatalf("got %q, %v", r.got, r.err)
	}
	if !strings.Contains(streams.ErrOut.(interface{ String() string }).String(), "請輸入 user@host") {
		t.Errorf("the invalid answer must get a zh-Hant hint")
	}
}

// runtimeEuidRoot reports whether the test already has the rights these paths ask for: root on Unix, an
// elevated process on Windows (CI runners are elevated).
func runtimeEuidRoot() bool {
	if runtime.GOOS == "windows" {
		return daemoncmd.Elevated()
	}
	return os.Geteuid() == 0
}

func TestCodeEnrollmentReexecsItselfUnderSudoWhenNotRoot(t *testing.T) {
	t.Setenv("HSULAB_CONNECT", "http://connect-api:8080/api/v1")
	if runtime.GOOS == "windows" {
		t.Skip("sudo re-exec is Unix-only; Windows asks for an elevated terminal")
	}
	if runtimeEuidRoot() {
		t.Skip("running as root: the sudo re-exec is not taken")
	}
	var got []string
	prev := sudoCommand
	sudoCommand = func(ctx context.Context, args ...string) *exec.Cmd {
		got = args
		return exec.CommandContext(ctx, "true")
	}
	t.Cleanup(func() { sudoCommand = prev })
	streams, _, _, errOut := iostreams.Test()
	f := &cmdutil.Factory{IOStreams: streams}
	if err := runCodeEnrollment(context.Background(), f, addRequest{name: "gpu1", kind: "PERSONAL", yes: true}); err != nil {
		t.Fatal(err)
	}
	// The effective Connect settings travel with the re-exec: sudo drops the environment otherwise.
	joined := strings.Join(got, " ")
	if !strings.Contains(joined, "HSULAB_CONNECT=http://connect-api:8080/api/v1") || !strings.Contains(joined, "HSULAB_CONFIG_DIR=") {
		t.Fatalf("the sudo argv must carry the Connect settings and config dir: %q", joined)
	}
	// The last arguments are: machine add --code --name gpu1 --yes, after "-- <exe>".
	if len(got) < 4 || got[0] != "--" || strings.Join(got[len(got)-6:], " ") != "machine add --code --name gpu1 --yes" {
		t.Fatalf("sudo arguments %v", got)
	}
	if !strings.Contains(errOut.String(), "系統管理員權限") {
		t.Errorf("status %q", errOut.String())
	}
}

func TestLocalInstallPassesTheLocalPortalOrigin(t *testing.T) {
	calls := stubSudo(t, trueCmd)
	streams, _, _, _ := iostreams.Test()
	l := &localRunner{exe: "/bin/hsulab", portal: "http://localhost:5173", streams: streams}
	if _, err := l.Run(context.Background(), "", remoteInstall, nil, true); err != nil {
		t.Fatal(err)
	}
	argv := strings.Join((*calls)[0], " ")
	if !strings.HasSuffix(argv, "/bin/hsulab daemon install --yes --portal http://localhost:5173") {
		t.Fatalf("install must carry the Portal it trusts: %q", argv)
	}
}

func TestRemoteInstallForQuotesOnlyAValidOrigin(t *testing.T) {
	cmd, err := remoteInstallFor("https://portal.hsulab.net")
	if err != nil || !strings.HasSuffix(cmd, `daemon install --yes --portal 'https://portal.hsulab.net'`) {
		t.Fatalf("got %q, %v", cmd, err)
	}
	for _, bad := range []string{"https://x.example';rm -rf /;'", "https://x.example/p", "http://x y"} {
		if _, err := remoteInstallFor(bad); err == nil {
			t.Errorf("%q must not reach a remote shell", bad)
		}
	}
}

func TestPortalOriginForProductionIsEmpty(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv("HSULAB_CONFIG_DIR", cfgDir)
	streams, _, _, _ := iostreams.Test()
	f := &cmdutil.Factory{IOStreams: streams, Config: config.Load}
	got, err := portalOriginFor(f)
	if err != nil || got != "" {
		t.Fatalf("production must pass no --portal, got %q, %v", got, err)
	}
}
