package smbcmd

import (
	"bytes"
	"context"
	"os"
	"slices"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// cifsMounter is a Linux computer without a desktop session: the kernel's SMB client. Mounting, /etc/fstab and the
// credentials file need root, so one step runs as root (rootstep.go) and gets everything, the password included,
// through its stdin.
type cifsMounter struct {
	root     func(ctx context.Context, req rootRequest) (rootResult, error)
	find     func(tool string) bool
	mounts   string // /proc/self/mounts
	fstab    string
	osFile   string // /etc/os-release
	uid, gid int
	user     string
}

func (*cifsMounter) method() string  { return "cifs" }
func (*cifsMounter) readsBack() bool { return false }

func (c *cifsMounter) preflight(context.Context) error {
	if c.find("mount.cifs") {
		return nil
	}
	return &clierr.Error{
		Exit: clierr.ExitError, Code: "cifs_utils_missing", Message: msg.T("cifs_utils_missing"),
		Hint: msg.T("hint_install", cifsInstallCommand(c.osFile)),
	}
}

// cifsInstallCommand names the package command of this distribution.
func cifsInstallCommand(osRelease string) string {
	data, _ := os.ReadFile(osRelease)
	var ids []string
	for line := range strings.SplitSeq(string(data), "\n") {
		key, value, _ := strings.Cut(line, "=")
		if key == "ID" || key == "ID_LIKE" {
			ids = append(ids, strings.Fields(strings.Trim(value, `"'`))...)
		}
	}
	for _, c := range []struct{ id, command string }{
		{"debian", "sudo apt install cifs-utils"},
		{"ubuntu", "sudo apt install cifs-utils"},
		{"fedora", "sudo dnf install cifs-utils"},
		{"rhel", "sudo dnf install cifs-utils"},
		{"arch", "sudo pacman -S cifs-utils"},
		{"suse", "sudo zypper install cifs-utils"},
		{"opensuse", "sudo zypper install cifs-utils"},
		{"alpine", "sudo apk add cifs-utils"},
	} {
		if slices.Contains(ids, c.id) {
			return c.command
		}
	}
	return "cifs-utils"
}

func (*cifsMounter) password(context.Context, *entry) (string, bool) { return "", false }
func (*cifsMounter) autostart(bool) error                            { return nil }

func (c *cifsMounter) autostartReady(e *entry) bool {
	data, err := os.ReadFile(c.fstab)
	return err == nil && bytes.Contains(data, []byte(fstabBegin(c.request(e)))) && !slices.ContainsFunc(e.Folders, func(f folder) bool {
		return !bytes.Contains(data, []byte(" "+fstabEscape(f.Path)+" cifs "))
	})
}

// mounted reads the kernel's table. An automount point counts: opening it connects the folder.
func (c *cifsMounter) mounted(_ context.Context, e *entry) (map[string]string, error) {
	data, err := os.ReadFile(c.mounts)
	if err != nil {
		return nil, err
	}
	at := map[string]bool{}
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 2 && (fields[2] == "cifs" || fields[2] == "smb3" || fields[2] == "autofs") {
			at[fstabUnescape(fields[1])] = true
		}
	}
	found := map[string]string{}
	for _, f := range e.Folders {
		if f.Path != "" && at[f.Path] {
			found[strings.ToLower(f.Name)] = f.Path
		}
	}
	return found, nil
}

func (c *cifsMounter) request(e *entry) rootRequest {
	return rootRequest{
		MachineID: e.MachineID, Machine: e.Machine, Host: e.Host, User: e.User, Domain: e.Domain, Folders: e.names(),
		Autostart: e.Autostart, UID: c.uid, GID: c.gid, Account: c.user,
	}
}

func (c *cifsMounter) connect(ctx context.Context, e *entry, password string) error {
	req := c.request(e)
	req.Action, req.Password = "apply", password
	res, err := c.root(ctx, req)
	for name, path := range res.Paths {
		f := e.folder(name)
		f.Path, f.Ours = path, true
	}
	if err != nil {
		if isLoginError(err) {
			return errLogin(e.User, err)
		}
		return err
	}
	e.Credential = e.Autostart
	return nil
}

func (c *cifsMounter) disconnect(ctx context.Context, e *entry) error {
	req := c.request(e)
	req.Action = "remove"
	for _, f := range e.Folders {
		if f.Path != "" {
			req.Paths = append(req.Paths, f.Path)
		}
	}
	_, err := c.root(ctx, req)
	return err
}
