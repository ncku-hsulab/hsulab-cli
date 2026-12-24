package smbcmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"

	ss "github.com/zalando/go-keyring/secret_service"
	"golang.org/x/sys/unix"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/config"
	"github.com/ncku-hsulab/hsulab-cli/internal/elevate"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

const (
	getTermios = unix.TCGETS
	setTermios = unix.TCSETS
)

// systemMounter picks the desktop's mounts inside a graphical session that has gvfs and a password store, and the
// kernel's elsewhere.
func systemMounter(streams *iostreams.IOStreams) (mounter, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	exe, err := elevate.Executable()
	if err != nil {
		return nil, err
	}
	dir, err := config.Dir()
	if err != nil {
		return nil, err
	}
	if (os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "") && findTool("gio") && gvfsHasSMB() {
		if secrets, err := openSecrets(); err == nil {
			configHome := os.Getenv("XDG_CONFIG_HOME")
			if configHome == "" {
				configHome = filepath.Join(home, ".config")
			}
			return &gioMounter{run: runCommand, secrets: secrets, item: desktopAutostart(configHome, exe, dir), exists: fileExists}, nil
		}
	}
	return newCIFSMounter(streams), nil
}

func newCIFSMounter(streams *iostreams.IOStreams) *cifsMounter {
	c := &cifsMounter{
		root: runRootStep(streams), find: findTool, mounts: "/proc/self/mounts", fstab: "/etc/fstab", osFile: "/etc/os-release",
		uid: os.Getuid(), gid: os.Getgid(),
	}
	if u, err := user.Current(); err == nil {
		c.user = u.Username
	}
	return c
}

func gvfsHasSMB() bool {
	for _, dir := range []string{"/usr/share/gvfs/mounts", "/usr/local/share/gvfs/mounts"} {
		if fileExists(filepath.Join(dir, "smb.mount")) {
			return true
		}
	}
	return false
}

// dbusSecrets talks to the Secret Service on the session bus: the password goes over the person's own socket.
type dbusSecrets struct{ service *ss.SecretService }

func openSecrets() (*dbusSecrets, error) {
	service, err := ss.NewSecretService()
	if err != nil {
		return nil, err
	}
	session, err := service.OpenSession() // fails when nothing provides the service
	if err != nil {
		return nil, err
	}
	return &dbusSecrets{service: service}, service.Close(session)
}

func (d *dbusSecrets) get(attributes map[string]string) (string, bool) {
	collection := d.service.GetLoginCollection()
	if d.service.Unlock(collection.Path()) != nil {
		return "", false
	}
	items, err := d.service.SearchItems(collection, attributes)
	if err != nil || len(items) == 0 {
		return "", false
	}
	session, err := d.service.OpenSession()
	if err != nil {
		return "", false
	}
	defer func() { _ = d.service.Close(session) }()
	secret, err := d.service.GetSecret(items[0], session.Path())
	if err != nil {
		return "", false
	}
	return string(secret.Value), true
}

func (d *dbusSecrets) set(label string, attributes map[string]string, value string) error {
	collection := d.service.GetLoginCollection()
	if err := d.service.Unlock(collection.Path()); err != nil {
		return err
	}
	session, err := d.service.OpenSession()
	if err != nil {
		return err
	}
	defer func() { _ = d.service.Close(session) }()
	if err := d.service.CreateItem(collection, label, attributes, ss.NewSecret(session.Path(), value)); err != nil {
		return err
	}
	if stored, ok := d.get(attributes); !ok || stored != value {
		return errors.New("the password store did not keep the item")
	}
	return nil
}

func (d *dbusSecrets) remove(attributes map[string]string) error {
	collection := d.service.GetLoginCollection()
	if err := d.service.Unlock(collection.Path()); err != nil {
		return err
	}
	items, err := d.service.SearchItems(collection, attributes)
	if err != nil {
		return err
	}
	for _, item := range items {
		if err := d.service.Delete(item); err != nil {
			return err
		}
	}
	return nil
}

// rootStepArgs is the hidden command that runs the root step.
var rootStepArgs = []string{"connect", "smb", "system"}

// runRootStep runs req as root: in this process when it already is root, otherwise through sudo, which asks for its
// password on the terminal while the request waits on stdin.
func runRootStep(streams *iostreams.IOStreams) func(context.Context, rootRequest) (rootResult, error) {
	return func(ctx context.Context, req rootRequest) (rootResult, error) {
		if os.Geteuid() == 0 {
			return systemRoot().do(ctx, req)
		}
		exe, err := elevate.Executable()
		if err != nil {
			return rootResult{}, err
		}
		body, err := json.Marshal(req) //nolint:gosec // the password goes to the root step through a pipe
		if err != nil {
			return rootResult{}, err
		}
		cmdutil.Status(streams, "%s", msg.T("asking_sudo"))
		cmdutil.FlushTerminalInput(os.Stdin)
		args := elevate.SudoArgs(exe, rootStepArgs, append(elevate.Env(), "HSULAB_LANG="+i18n.Current().String()))
		if !streams.CanPrompt() {
			args = append([]string{"-n"}, args...)
		}
		cmd := exec.CommandContext(ctx, "sudo", args...) //nolint:gosec // this executable with fixed arguments; the request goes through stdin
		cmd.Stdin = bytes.NewReader(body)
		cmd.Stderr = streams.ErrOut
		var out bytes.Buffer
		cmd.Stdout = &out
		runErr := cmd.Run()
		var res rootResult
		if json.Unmarshal(out.Bytes(), &res) != nil {
			if ctx.Err() != nil {
				return rootResult{}, clierr.ErrCanceled
			}
			return rootResult{}, &clierr.Error{Exit: clierr.ExitForbidden, Code: "sudo_failed", Message: msg.T("sudo_failed"), Hint: msg.T("hint_sudo_failed"), Err: runErr}
		}
		return res, res.err()
	}
}

// findTool looks in PATH and in the directories a normal account's PATH often lacks.
func findTool(name string) bool {
	if _, err := exec.LookPath(name); err == nil {
		return true
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/local/sbin"} {
		if info, err := os.Stat(filepath.Join(dir, name)); err == nil && info.Mode()&0o111 != 0 {
			return true
		}
	}
	return false
}
