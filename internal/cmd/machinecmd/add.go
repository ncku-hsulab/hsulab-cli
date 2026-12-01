package machinecmd

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/authcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/daemoncmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/devicecmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/config"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// nameRuleMessage is shown when a machine name breaks the DNS-label rule.
const nameRuleMessage = "機器名稱只能使用小寫英文字母、數字與連字號（-），不能以連字號開頭或結尾，長度為 1 到 40 個字元"

// sshTargetHint is shown when the SSH target is not user@host.
const sshTargetHint = "請輸入 user@host，例如 ops@gpu1.example.edu"

// addRequest holds the flags of `machine add`.
type addRequest struct {
	target, name, kind, joinSecret string
	yes, code                      bool
}

func newAddCmd(f *cmdutil.Factory) *cobra.Command {
	var req addRequest
	cmd := &cobra.Command{
		Use:   "add",
		Short: "Enroll this computer or a remote machine with HsuLab Connect",
		Long: `Enroll this computer, or a remote machine over SSH, with HsuLab Connect.

With no flags it is guided: it signs you in if needed, asks which machine to add, proposes a name, and
sets up the device chain. Installing hsulabd on this computer asks for administrator rights through sudo
(on Windows, run it from an elevated PowerShell).`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runAdd(cmd.Context(), f, req)
		},
	}
	cmd.Flags().StringVar(&req.target, "ssh", "", "enroll over SSH: user@host (run from your computer)")
	cmd.Flags().StringVar(&req.name, "name", "", "machine name, a DNS label such as gpu1; derived when omitted")
	cmd.Flags().StringVar(&req.kind, "kind", "PERSONAL", "PERSONAL or LAB")
	cmd.Flags().StringVar(&req.joinSecret, "join-secret", "", "LAB only: the secret of a signed join token (its administrator signers approve the machine)")
	cmd.Flags().BoolVarP(&req.yes, "yes", "y", false, "do not ask for confirmation")
	cmd.Flags().BoolVar(&req.code, "code", false, "enroll this computer with a code: shows a user code and words to approve on another signed-in device (no sign-in here; needs sudo)")
	_ = cmd.RegisterFlagCompletionFunc("kind", cobra.FixedCompletions([]string{"PERSONAL", "LAB"}, cobra.ShellCompDirectiveNoFileComp))
	return cmd
}

// guidedChoice is the answer to "which machine": this computer, another one over SSH, or a code enrollment
// that a signed-in device approves.
type guidedChoice int

const (
	guidedThis guidedChoice = iota
	guidedSSH
	guidedCode
)

// chooseGuided asks which machine to add when no flags say so. A headless computer cannot sign in through a
// browser, so the code enrollment is offered in place of a device-code sign-in. Declining the browser
// sign-in on a computer that has one also offers the code enrollment. --yes takes the default without asking.
func chooseGuided(ctx context.Context, f *cmdutil.Factory, req addRequest) (guidedChoice, error) {
	streams := f.IOStreams
	headless := authcmd.BrowserUnavailable()
	if req.yes {
		if headless {
			return guidedCode, nil
		}
		return guidedThis, nil
	}
	if headless {
		choice, err := cmdutil.Select(ctx, streams, "要加入哪台？", []string{"在另一台裝置核准（顯示代碼）", "另一台（透過 SSH）"}, 0)
		if err != nil {
			return 0, err
		}
		if choice == 0 {
			return guidedCode, nil
		}
		return guidedSSH, nil
	}
	// The menu is decided from the local store only. Asking the Portal here would hold the first prompt behind a
	// network call; an expired sign-in is handled after the choice, by EnsureSignedIn.
	stored, err := authcmd.HasStoredSignIn(f)
	if err != nil {
		return 0, err
	}
	if !stored {
		choice, err := cmdutil.Select(ctx, streams, "這台電腦需要登入 Portal 帳號。", []string{"用瀏覽器登入", "在另一台裝置核准（顯示代碼）"}, 0)
		if err != nil {
			return 0, err
		}
		if choice == 1 {
			return guidedCode, nil
		}
	}
	choice, err := cmdutil.Select(ctx, streams, "要加入哪台？", []string{"這台電腦", "另一台（透過 SSH）"}, 0)
	if err != nil {
		return 0, err
	}
	if choice == 1 {
		return guidedSSH, nil
	}
	return guidedThis, nil
}

// runAdd is the guided enrollment. Everything that can be checked up front is checked before anything
// changes: flags, privileges, sign-in, the chain and the name.
func runAdd(ctx context.Context, f *cmdutil.Factory, req addRequest) error {
	streams := f.IOStreams
	if req.joinSecret != "" && req.kind != "LAB" {
		return clierr.UsageError("--join-secret 只用於 LAB 機器，請加上 --kind LAB")
	}
	if req.name != "" && !validMachineName(req.name) {
		return clierr.UsageError("%s", nameRuleMessage)
	}
	if req.code {
		return runCodeEnrollment(ctx, f, req)
	}
	if done, err := reexecAsOwner(ctx); done || err != nil {
		return err
	}
	if req.target == "" && req.joinSecret == "" {
		choice, err := chooseGuided(ctx, f, req)
		if err != nil {
			return err
		}
		switch choice {
		case guidedCode:
			req.code = true
			return runCodeEnrollment(ctx, f, req)
		case guidedSSH:
			if req.target, err = promptSSHTarget(ctx, streams); err != nil {
				return err
			}
		}
	}
	if err := authcmd.EnsureSignedIn(ctx, f); err != nil {
		return err
	}
	if req.target == "" {
		if err := checkLocalPrivileges(streams); err != nil {
			return err
		}
	}
	key, err := enrollmentKey(f)
	if err != nil {
		return err
	}
	api, err := newConnect(f)
	if err != nil {
		return err
	}

	var runner sshRunner
	def := ""
	portal, err := portalOriginFor(f)
	if err != nil {
		return err
	}
	if req.target != "" {
		runner = systemSSH{Portal: portal}
		if req.name == "" {
			host, err := remoteHostname(ctx, runner, req.target)
			if err != nil {
				return err
			}
			def = nameFromHostname(host)
		}
	} else {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		runner = &localRunner{exe: exe, portal: portal, streams: streams}
		if req.name == "" {
			def = defaultLocalName()
		}
	}
	chooser := newNameChooser(streams, req.yes, listedMachineNames(api))
	label := localDeviceLabel()
	if req.target != "" {
		cmdutil.Status(streams, "將透過 SSH 在 %s 安裝 hsulabd、產生機器金鑰，並用你的裝置金鑰簽署加入。\n安裝時遠端的 sudo 可能會要求輸入密碼。", req.target)
	} else {
		cmdutil.Status(streams, "將在這台電腦安裝 hsulabd、產生機器金鑰，並用你的裝置金鑰簽署加入。\n安裝需要系統管理員權限，系統會要求輸入 sudo 密碼。")
	}
	if err := devicecmd.EnsureChain(ctx, f, authcmd.DeviceSession(f), label, false); err != nil {
		return err
	}
	res, err := enrollWithNames(ctx, namePlan{
		chooser: chooser, def: def, explicit: req.name,
		attempt: func(ctx context.Context, name string) (enrollResult, error) {
			return enrollSSH(ctx, runner, api, key, req.target, name, req.kind, req.joinSecret, time.Now)
		},
		rollback: func(ctx context.Context) error {
			_, err := runner.Run(ctx, req.target, remoteUninstall, nil, true)
			return err
		},
	})
	if err != nil {
		return err
	}
	cmdutil.Status(streams, "已加入 %s", res.Name)
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	cmdutil.Status(streams, "下一步：執行 hsulab machine list 查看這台機器。")
	return printer.Print(res, func(t *output.Table) {
		t.Field("Machine", res.Name+" ("+res.MachineID+")")
		if res.MachineWords != "" {
			t.Field("Machine words", res.MachineWords)
		}
		if res.SignerWords != "" {
			t.Field("Signer chain words", res.SignerWords)
		}
	})
}

// namePlan drives enrollWithNames: how to choose names, one enrollment attempt, and how to roll back.
type namePlan struct {
	chooser  *nameChooser
	def      string // derived default name ("" when none)
	explicit string // the name from --name, when given
	attempt  func(ctx context.Context, name string) (enrollResult, error)
	rollback func(ctx context.Context) error
	// keepInstalledOnNameConflict keeps what this run installed when the name is taken: the enrollment never
	// got past the name, so the same daemon (and key) serves the next attempt. Nothing is installed and removed.
	keepInstalledOnNameConflict bool
}

// enrollWithNames runs attempts until one enrolls. A name Connect already holds (at enrollment or at
// approval) is rejected, the install of that attempt is rolled back, and the next free name is offered.
// A failure after the install also rolls it back, so nothing is left half done.
func enrollWithNames(ctx context.Context, plan namePlan) (enrollResult, error) {
	name := plan.explicit
	base := plan.def // suffixes are always counted from the base name, never from a taken suggestion
	def := base
	explicit := plan.explicit != ""
	for attempt := 1; ; attempt++ {
		if name == "" {
			chosen, err := plan.chooser.choose(ctx, def)
			if err != nil {
				return enrollResult{}, err
			}
			name = chosen
		}
		res, err := plan.attempt(ctx, name)
		if err == nil {
			return res, nil
		}
		keep := plan.keepInstalledOnNameConflict && isNameConflict(err)
		if res.installed && !keep {
			if rbErr := plan.rollback(context.WithoutCancel(ctx)); rbErr != nil {
				return res, &clierr.Error{Exit: clierr.ExitError, Code: "rollback_failed", Message: "無法移除剛安裝的 hsulabd", Hint: "請執行 hsulab daemon uninstall --purge", Err: rbErr}
			}
		}
		if ctx.Err() != nil {
			return res, canceledError(plan.chooser.streams, res.installed)
		}
		if !isNameConflict(err) {
			if res.installed {
				cmdutil.Status(plan.chooser.streams, "加入失敗，已移除剛安裝的 hsulabd，沒有變更。")
			}
			return res, err
		}
		if attempt >= maxNameAttempts {
			return res, &clierr.Error{Exit: clierr.ExitConflict, Code: "name_taken", Message: "找不到可用的機器名稱，請用 --name 指定一個", Err: err}
		}
		plan.chooser.reject(name)
		if explicit {
			if !plan.chooser.interactive {
				return res, &clierr.Error{Exit: clierr.ExitConflict, Code: "name_taken", Message: fmt.Sprintf("機器名稱 %s 已被使用，可改用 --name %s-2", name, name), Err: err}
			}
			explicit = false
		}
		// The next question explains the clash and prefills the suggested name (nameChooser.choose).
		def = base
		name = ""
	}
}

// canceledError reports a Ctrl-C. installed says whether this run had installed hsulabd, which has been
// removed again by then.
func canceledError(streams *iostreams.IOStreams, installed bool) error {
	if installed {
		cmdutil.Status(streams, "已取消，已移除剛安裝的 hsulabd，沒有變更。")
	} else {
		cmdutil.Status(streams, "已取消，沒有變更。")
	}
	return &clierr.Error{Exit: clierr.ExitCanceled, Code: "canceled", Message: "已取消"}
}

// promptSSHTarget asks for user@host until the answer is a valid SSH target.
func promptSSHTarget(ctx context.Context, streams *iostreams.IOStreams) (string, error) {
	for {
		answer, err := cmdutil.Prompt(ctx, streams, "SSH 目標 (user@host)", "")
		if err != nil {
			return "", err
		}
		if sshTargetPattern.MatchString(answer) {
			return answer, nil
		}
		cmdutil.Status(streams, sshTargetHint)
	}
}

// checkLocalPrivileges makes the rights problem visible before anything changes. Unix asks for sudo
// when it needs it. Windows cannot ask, so the terminal must already be elevated. Without a terminal
// nothing can ask, so the run stops before any change.
func checkLocalPrivileges(streams *iostreams.IOStreams) error {
	if runtime.GOOS == "windows" {
		if daemoncmd.Elevated() {
			return nil
		}
		return &clierr.Error{Exit: clierr.ExitForbidden, Code: "not_elevated", Message: "在這台 Windows 電腦加入需要系統管理員權限", Hint: "請用「以系統管理員身分執行」開啟 PowerShell 後再執行 hsulab machine add，或改用 --ssh user@host"}
	}
	if os.Geteuid() == 0 || streams.CanPrompt() {
		return nil
	}
	return &clierr.Error{Exit: clierr.ExitForbidden, Code: "not_elevated", Message: "非互動模式加入這台電腦需要系統管理員權限", Hint: "請在終端機執行 hsulab machine add，或加上 --ssh user@host"}
}

// localDeviceLabel names this computer in the person's device list.
func localDeviceLabel() string {
	host, _ := os.Hostname()
	if host == "" {
		return "這台電腦"
	}
	return host
}

// reexecAsOwner runs the command as the user who ran sudo, so the sign-in and device key belong to that
// user. It reports whether it did the work.
func reexecAsOwner(ctx context.Context) (bool, error) {
	user := os.Getenv("SUDO_USER")
	if runtime.GOOS == "windows" || os.Geteuid() != 0 || user == "" || user == "root" {
		return false, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return true, err
	}
	cmd := exec.CommandContext(ctx, "sudo", ownerReexecArgs(user, exe, os.Args[1:], hsulabEnv())...) //nolint:gosec // re-runs this executable as the original user
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return true, cmd.Run()
}

// ownerReexecArgs is the sudo argument list that runs exe with args as user, with env passed through.
func ownerReexecArgs(user, exe string, args, env []string) []string {
	out := append([]string{"-u", user, "--", "env"}, env...)
	out = append(out, exe)
	return append(out, args...)
}

// portalOriginFor is the Portal origin this computer signs in to, which its daemon must trust. Empty means the
// production default (no --portal is passed).
func portalOriginFor(f *cmdutil.Factory) (string, error) {
	cfg, err := f.Config()
	if err != nil {
		return "", err
	}
	if cfg.PortalURL() == config.DefaultPortal {
		return "", nil
	}
	return cfg.PortalURL(), nil
}
