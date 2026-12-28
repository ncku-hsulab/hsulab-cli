package machinecmd

import (
	"context"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/automation"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/authcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/daemoncmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/config"
	"github.com/ncku-hsulab/hsulab-cli/internal/elevate"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// addRequest holds the flags of `machine add`.
type addRequest struct {
	target, name, kind, joinSecret string
	yes, code                      bool
	personal, noSSH                bool
	// noService (hidden, automation account only) skips the service install: hsulabd already runs in the
	// foreground (`hsulab daemon run`), as in a container without systemd.
	noService bool
}

func newAddCmd(f *cmdutil.Factory) *cobra.Command {
	var req addRequest
	cmd := &cobra.Command{
		Use:   "add",
		Short: "Enroll this computer or a remote machine with HsuLab Connect",
		Long: `Enroll this computer, or a remote machine over SSH, with HsuLab Connect.

With no flags it is guided: it asks which machine to add and proposes a name. If this computer can't
manage your Connect machines yet, it first takes two steps: 1 · sign in to your account (登入帳號),
2 · authorize this computer (授權這台電腦). Signing in only proves who you are; machines accept only
changes signed by devices you approved, and the Portal can't approve on your behalf, so each
computer does this once. Installing hsulabd on this computer asks for administrator rights through sudo
(on Windows, run it from an elevated PowerShell).

Run it in a terminal: a person signs in, approves and types the sudo password.`,
		Example: `  hsulab connect machine add
  hsulab connect machine add --name gpu1 --ssh user@host
  hsulab connect machine add --code`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runAdd(cmd.Context(), f, req)
		},
	}
	registerPersonalAdd(cmd, &req)
	cmd.Flags().StringVar(&req.target, "ssh", "", "enroll over SSH: user@host (run from your computer)")
	cmd.Flags().StringVar(&req.name, "name", "", "machine name, a DNS label such as gpu1; derived when omitted")
	cmd.Flags().StringVar(&req.kind, "kind", "PERSONAL", "PERSONAL or LAB")
	cmd.Flags().StringVar(&req.joinSecret, "join-secret", "", "LAB only: the secret of a signed join token (its administrator signers approve the machine)")
	cmd.Flags().BoolVarP(&req.yes, "yes", "y", false, "do not ask for confirmation")
	cmd.Flags().BoolVar(&req.code, "code", false, "enroll this computer with a code: shows a user code and words to approve on another signed-in device (no sign-in here; needs sudo)")
	cmd.Flags().BoolVar(&req.noService, "no-service", false, "automation account only: use the hsulabd already running here instead of installing the service")
	_ = cmd.Flags().MarkHidden("no-service")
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
		choice, err := cmdutil.Select(ctx, streams, msg.T("which_machine"), []string{msg.T("opt_code_elsewhere"), msg.T("opt_other_ssh")}, 0)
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
		choice, err := cmdutil.Select(ctx, streams, msg.T("needs_portal_sign_in"), []string{msg.T("opt_browser_sign_in"), msg.T("opt_code_elsewhere")}, 0)
		if err != nil {
			return 0, err
		}
		if choice == 1 {
			return guidedCode, nil
		}
	}
	choice, err := cmdutil.Select(ctx, streams, msg.T("which_machine"), []string{msg.T("opt_this_computer"), msg.T("opt_other_ssh")}, 0)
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
		return clierr.UsageError("%s", msg.T("join_secret_lab_only"))
	}
	if req.name != "" && !validMachineName(req.name) {
		return clierr.UsageError("%s", msg.T("name_rule"))
	}
	account, err := automation.FromEnv()
	if err != nil {
		return err
	}
	if err := checkNoService(req, account != nil); err != nil {
		return err
	}
	if req.noSSH && !req.personal {
		return clierr.UsageError("--no-ssh requires --personal")
	}
	if req.personal && (req.kind != "PERSONAL" || req.code || req.target != "" || req.noService || account != nil) {
		return clierr.UsageError("--personal requires local personal enrollment with your own sign-in")
	}
	if req.code {
		return runCodeEnrollment(ctx, f, req)
	}
	if done, err := reexecAsOwner(ctx); done || err != nil {
		return err
	}
	// The automation account signs in with its key, so there is nothing to choose: it enrolls this computer
	// unless --ssh says otherwise.
	var login string
	if req.personal {
		if !req.noSSH {
			login, err = personalLogin(ctx, f)
		}
		if err != nil {
			return err
		}
		req.yes = true
	} else if req.target == "" && req.joinSecret == "" && account == nil {
		choice, err := chooseGuided(ctx, f, req)
		if err != nil {
			return err
		}
		switch choice {
		case guidedThis:
			if req.kind == "PERSONAL" && !req.yes && streams.CanPrompt() {
				req.personal, login, err = guidedPersonal(ctx, f)
				if err != nil {
					return err
				}
			}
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
		exe, err := elevate.Executable()
		if err != nil {
			return err
		}
		local := &localRunner{exe: exe, portal: portal, streams: streams, noService: req.noService, helper: rootHelperFromEnv()}
		runner = local
		// A computer that is already a machine is not added twice; say so before asking anything else.
		if st, up := localStatus(ctx); up && st.MachineID != "" && !req.noService {
			return alreadyEnrolled(st.MachineID)
		}
		if req.noService {
			if err := local.checkDaemon(ctx); err != nil {
				return err
			}
		}
		if req.name == "" {
			def = defaultLocalName()
		}
	}
	chooser := newNameChooser(streams, req.yes, listedMachineNames(api))
	if req.target != "" {
		cmdutil.Status(streams, "%s", msg.T("plan_ssh", req.target))
	} else {
		if euid() == 0 || rootHelperFromEnv() != nil {
			cmdutil.Status(streams, "%s", msg.T("plan_local_root"))
		} else {
			cmdutil.Status(streams, "%s", msg.T("plan_local"))
		}
	}
	key, err := ensureSigner(ctx, f)
	if err != nil {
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
	cmdutil.Status(streams, "%s", msg.T("added", res.Name))
	// A join token's holder is not a signer, so an administrator finishes that machine in the Portal.
	if req.personal {
		if err := finishPersonal(ctx, f, api, key, res.MachineID, login); err != nil {
			failure := *clierr.AsError(err)
			failure.Message = "Enrolled " + res.Name + ". Do not enroll again. Check personal access and SSH setup. " + failure.Message
			return &failure
		}
	} else if req.joinSecret == "" {
		if joined, err := joinMesh(ctx, f, api, res.MachineID); err != nil || !joined {
			cmdutil.Status(streams, "%s", msg.T("mesh_not_joined", res.Name))
		} else if req.kind == "LAB" {
			cmdutil.Status(streams, "%s", msg.T("mesh_joined_lab", res.Name))
		} else {
			cmdutil.Status(streams, "%s", msg.T("mesh_joined", res.Name))
		}
	}
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	cmdutil.Status(streams, "%s", msg.T("next_machine_list"))
	return printer.Print(res, func(t *output.Table) {
		t.Field("Machine", res.Name+" ("+res.MachineID+")")
		if res.MachineWords != "" {
			t.Field("Machine words", res.MachineWords)
		}
		if len(res.Signers) > 0 {
			t.Field(msg.T("label_lab_signers"), strings.Join(res.Signers, "、"))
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

// enrollWithNames enrolls the machine (tryNames). When a later step failed although Connect already holds the machine,
// its name stays taken, so the last line says what to remove before another try.
func enrollWithNames(ctx context.Context, plan namePlan) (enrollResult, error) {
	res, err := tryNames(ctx, plan)
	if err != nil && res.registered {
		cmdutil.Status(plan.chooser.streams, "%s", msg.T("remove_registered", res.Name))
	}
	return res, err
}

// tryNames runs attempts until one enrolls. A name Connect already holds (at enrollment or at
// approval) is rejected, the install of that attempt is rolled back, and the next free name is offered.
// A failure after the install also rolls it back, so nothing is left half done.
func tryNames(ctx context.Context, plan namePlan) (enrollResult, error) {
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
				return res, &clierr.Error{Exit: clierr.ExitError, Code: "rollback_failed", Message: msg.T("rollback_failed"), Hint: msg.T("rollback_hint"), Err: rbErr}
			}
		}
		if ctx.Err() != nil {
			return res, canceledError(plan.chooser.streams, res)
		}
		if !isNameConflict(err) {
			if res.installed {
				cmdutil.Status(plan.chooser.streams, "%s", msg.T("failed_rolled_back"))
			}
			return res, err
		}
		if attempt >= maxNameAttempts {
			return res, &clierr.Error{Exit: clierr.ExitConflict, Code: "name_taken", Message: msg.T("no_free_name"), Err: err}
		}
		plan.chooser.reject(name)
		if explicit {
			if !plan.chooser.interactive {
				return res, &clierr.Error{Exit: clierr.ExitConflict, Code: "name_taken", Message: msg.T("name_taken_try", name, name), Err: err}
			}
			explicit = false
		}
		// The next question explains the clash and prefills the suggested name (nameChooser.choose).
		def = base
		name = ""
	}
}

// canceledError reports a Ctrl-C during the attempt res. An hsulabd that the attempt installed has been removed by then.
func canceledError(streams *iostreams.IOStreams, res enrollResult) error {
	switch {
	case res.installed:
		cmdutil.Status(streams, "%s", msg.T("canceled_rolled_back"))
	case !res.registered:
		cmdutil.Status(streams, "%s", msg.T("canceled_no_change"))
	}
	return &clierr.Error{Exit: clierr.ExitCanceled, Code: "canceled", Message: msg.T("canceled")}
}

// promptSSHTarget asks for user@host until the answer is a valid SSH target.
func promptSSHTarget(ctx context.Context, streams *iostreams.IOStreams) (string, error) {
	for {
		answer, err := cmdutil.Prompt(ctx, streams, msg.T("ssh_target_prompt"), "")
		if err != nil {
			return "", err
		}
		if sshTargetPattern.MatchString(answer) {
			return answer, nil
		}
		cmdutil.Status(streams, "%s", msg.T("ssh_target_hint"))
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
		return &clierr.Error{Exit: clierr.ExitForbidden, Code: "not_elevated", Message: msg.T("windows_needs_admin"), Hint: msg.T("windows_admin_or_ssh", "hsulab connect machine add")}
	}
	if os.Geteuid() == 0 || streams.CanPrompt() {
		return nil
	}
	return &clierr.Error{Exit: clierr.ExitForbidden, Code: "not_elevated", Message: msg.T("noninteractive_admin"), Hint: msg.T("noninteractive_hint")}
}

// checkNoService accepts --no-service only for the automation account, on this computer, as root: it talks to an
// hsulabd that was started by hand (`hsulab daemon run`), which runs as root.
func checkNoService(req addRequest, automationAccount bool) error {
	if !req.noService {
		return nil
	}
	switch {
	case !automationAccount:
		return clierr.UsageError("%s", msg.T("no_service_automation_only"))
	case req.target != "" || req.code:
		return clierr.UsageError("%s", msg.T("no_service_local_only"))
	case runtime.GOOS == "windows" || euid() != 0:
		return &clierr.Error{Exit: clierr.ExitForbidden, Code: "not_elevated", Message: msg.T("no_service_needs_root")}
	}
	return nil
}

// euid is the effective user ID; tests replace it.
var euid = os.Geteuid

// localDeviceLabel names this computer in the person's device list.
func localDeviceLabel() string {
	host, _ := os.Hostname()
	if host == "" {
		return msg.T("this_computer")
	}
	return host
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
