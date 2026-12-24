package smbcmd

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// mounter connects folders the way one operating system does it.
type mounter interface {
	method() string
	// preflight reports a missing tool before anything is asked.
	preflight(ctx context.Context) error
	// password returns the stored password, when this account can read it back.
	password(ctx context.Context, e *entry) (string, bool)
	// readsBack is false where only the system can read a stored password.
	readsBack() bool
	// mounted maps the folders of e that are connected now to their paths.
	mounted(ctx context.Context, e *entry) (map[string]string, error)
	// connect stores the password ("" keeps the stored one), mounts what is missing and records it in e.
	connect(ctx context.Context, e *entry, password string) error
	// disconnect undoes what e records and nothing else.
	disconnect(ctx context.Context, e *entry) error
	// autostart installs or removes the login connection that all entries share; autostartReady reports whether it
	// is in place.
	autostart(on bool) error
	autostartReady(e *entry) bool
}

// command is one run of a system tool. A secret goes in Stdin, never in Args or Env.
type command struct {
	Name  string
	Args  []string
	Stdin string
}

// runner runs system tools. Tests replace it.
type runner func(ctx context.Context, c command) (stdout, stderr string, err error)

func runCommand(ctx context.Context, c command) (string, string, error) {
	cmd := exec.CommandContext(ctx, c.Name, c.Args...) //nolint:gosec // system tools with arguments built here; secrets go through stdin
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.Stdin = strings.NewReader(c.Stdin)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	return out.String(), errOut.String(), err
}

// errMount reports a folder that did not mount, with what the system said.
func errMount(name, detail string, cause error) error {
	return &clierr.Error{
		Exit: clierr.ExitError, Code: "smb_mount_failed", Message: msg.T("mount_failed", name, strings.TrimSpace(detail)),
		Hint: msg.T("hint_mount_failed"), Err: cause,
	}
}

func errNoFolder(name string, cause error) error {
	return &clierr.Error{Exit: clierr.ExitNotFound, Code: "smb_folder_not_found", Message: msg.T("folder_not_found", name), Err: cause}
}

func errBusy(path string, cause error) error {
	return &clierr.Error{Exit: clierr.ExitConflict, Code: "smb_folder_in_use", Message: msg.T("folder_in_use", path), Hint: msg.T("hint_folder_in_use"), Err: cause}
}
