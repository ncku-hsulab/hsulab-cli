package smbcmd

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// macMounter uses what Finder uses: NetFS mounts under /Volumes without administrator rights, and an internet password
// in the login Keychain. The password reaches /usr/bin/security through its stdin and NetFS inside this process.
type macMounter struct {
	run runner
	// mountURL is NetFSMountURLSync: it returns the mount point, or an errno.
	mountURL func(url, account, password string) (path string, errno int)
	item     loginItem
	// keychain is empty for the default one; tests name their own.
	keychain string
}

func (*macMounter) method() string                  { return "macos" }
func (*macMounter) byAddress() bool                 { return false }
func (*macMounter) readsBack() bool                 { return true }
func (*macMounter) preflight(context.Context) error { return nil }
func (m *macMounter) autostartReady(*entry) bool    { return m.item.ready() }

// autostart also loads or unloads the login item, so that it works before the next login. Without a graphical session,
// as over SSH, launchd refuses and the next login loads it.
func (m *macMounter) autostart(on bool) error {
	if on == m.item.ready() {
		return nil
	}
	if err := m.item.set(on); err != nil {
		return err
	}
	domain := "gui/" + strconv.Itoa(os.Getuid())
	_, _, _ = m.run(context.Background(), command{Name: "/bin/launchctl", Args: []string{"bootout", domain + "/" + launchAgentLabel}})
	if on {
		_, _, _ = m.run(context.Background(), command{Name: "/bin/launchctl", Args: []string{"bootstrap", domain, m.item.path}})
	}
	return nil
}

// securityArgs selects the Keychain item of e.
func (m *macMounter) securityArgs(verb string, e *entry, flags ...string) []string {
	args := append([]string{verb, "-s", e.Host, "-a", e.account(), "-r", "smb "}, flags...)
	if m.keychain != "" {
		args = append(args, m.keychain)
	}
	return args
}

func (m *macMounter) password(ctx context.Context, e *entry) (string, bool) {
	if !e.Credential {
		return "", false // someone else's item: reading it would open a system dialog
	}
	return m.readPassword(ctx, e)
}

// readPassword reads the item with -g, which marks a password it prints as hexadecimal; -w does not.
func (m *macMounter) readPassword(ctx context.Context, e *entry) (string, bool) {
	_, stderr, err := m.run(ctx, command{Name: "/usr/bin/security", Args: m.securityArgs("find-internet-password", e, "-g")})
	if err != nil {
		return "", false
	}
	for line := range strings.SplitSeq(stderr, "\n") {
		value, ok := strings.CutPrefix(line, "password: ")
		if !ok {
			continue
		}
		if raw, ok := strings.CutPrefix(value, "0x"); ok {
			raw, _, _ = strings.Cut(raw, " ")
			data, err := hex.DecodeString(raw)
			return string(data), err == nil
		}
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			return value[1 : len(value)-1], true
		}
	}
	return "", false
}

func (m *macMounter) store(ctx context.Context, e *entry, password string) error {
	if current, ok := m.password(ctx, e); ok && current == password {
		return nil
	}
	_, _, err := m.run(ctx, command{Name: "/usr/bin/security", Args: m.securityArgs("find-internet-password", e)})
	existed := err == nil
	if existed {
		// Changing who may read an item asks the person in a dialog; a new item does not.
		if _, stderr, err := m.run(ctx, command{Name: "/usr/bin/security", Args: m.securityArgs("delete-internet-password", e)}); err != nil {
			return errStore(stderr, err)
		}
	}
	// security -i reads the command from stdin, so the password is in no argument list. Hexadecimal needs no quoting.
	quoted := []string{"add-internet-password"}
	for _, arg := range m.securityArgs("", e, "-l", e.Host, "-j", "HsuLab Connect", "-T", "/usr/bin/security",
		"-T", "/System/Library/CoreServices/NetAuthAgent.app", "-X", hex.EncodeToString([]byte(password)))[1:] {
		quoted = append(quoted, `"`+strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(arg)+`"`)
	}
	_, stderr, err := m.run(ctx, command{Name: "/usr/bin/security", Args: []string{"-i"}, Stdin: strings.Join(quoted, " ") + "\n"})
	// security -i can end with 0 after a failed command: only the item itself proves it was stored.
	if stored, ok := m.readPassword(ctx, e); !ok || stored != password {
		return errStore(stderr, err)
	}
	e.KeepCredential = e.KeepCredential || existed && !e.Credential
	e.Credential = true
	return nil
}

func errStore(detail string, cause error) error {
	return &clierr.Error{Exit: clierr.ExitError, Code: "credential_store_failed", Message: msg.T("store_failed", strings.TrimSpace(detail)), Err: cause}
}

func (m *macMounter) mounted(ctx context.Context, e *entry) (map[string]string, error) {
	out, stderr, err := m.run(ctx, command{Name: "/sbin/mount", Args: []string{"-t", "smbfs"}})
	if err != nil {
		return nil, fmt.Errorf("list mounts: %w: %s", err, stderr)
	}
	found := map[string]string{}
	for line := range strings.SplitSeq(out, "\n") {
		// //user@host/share on /Volumes/share (smbfs, nodev, nosuid, mounted by me)
		source, rest, ok := strings.Cut(line, " on ")
		end := strings.LastIndex(rest, " (")
		if !ok || end < 0 {
			continue
		}
		u, err := url.Parse("smb:" + source)
		if err != nil || !strings.EqualFold(u.Hostname(), e.Host) {
			continue
		}
		_, user, hasDomain := strings.Cut(u.User.Username(), ";")
		if !hasDomain {
			user = u.User.Username()
		}
		if strings.EqualFold(user, e.User) {
			found[strings.ToLower(strings.Trim(u.Path, "/"))] = rest[:end]
		}
	}
	return found, nil
}

// errno values NetFS returns.
const (
	macNoEntry = 2
	macAccess  = 13
	macExists  = 17
	macAuth    = 80
)

func (m *macMounter) connect(ctx context.Context, e *entry, password string) (failures, error) {
	if password == "" {
		stored, ok := m.password(ctx, e)
		if !ok {
			return nil, errLogin(e.User, nil)
		}
		password = stored
	} else if err := m.store(ctx, e, password); err != nil {
		return nil, err
	}
	now, err := m.mounted(ctx, e)
	if err != nil {
		return nil, err
	}
	return eachFolder(e.names(), func(name string) error {
		f := e.folder(name)
		if path, ok := now[strings.ToLower(f.Name)]; ok {
			f.Ours = f.Ours && f.Path == path
			f.Path = path
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		u := url.URL{Scheme: "smb", Host: e.Host, Path: "/" + f.Name}
		path, errno := m.mountURL(u.String(), e.account(), password)
		switch {
		case errno == 0 && path != "":
			f.Path, f.Ours = path, true
			return nil
		case errno == macExists:
			return errMount(f.Name, msg.T("mounted_elsewhere"), nil)
		case errno == macAuth:
			return errLogin(e.User, nil)
		case errno == macAccess:
			return errDenied(f.Name, nil)
		case errno == macNoEntry:
			return errNoFolder(f.Name, nil)
		}
		return errMount(f.Name, fmt.Sprintf("NetFS %d", errno), nil)
	})
}

func (m *macMounter) disconnect(ctx context.Context, e *entry) error {
	now, err := m.mounted(ctx, e)
	if err != nil {
		return err
	}
	for _, f := range e.Folders {
		path, ok := now[strings.ToLower(f.Name)]
		if !ok || !f.Ours || path != f.Path {
			continue
		}
		if _, stderr, err := m.run(ctx, command{Name: "/sbin/umount", Args: []string{path}}); err != nil {
			return errBusy(path, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr)))
		}
	}
	if !e.Credential || e.KeepCredential {
		return nil
	}
	if _, _, err := m.run(ctx, command{Name: "/usr/bin/security", Args: m.securityArgs("find-internet-password", e)}); err != nil {
		return nil //nolint:nilerr // the item is gone already
	}
	if _, stderr, err := m.run(ctx, command{Name: "/usr/bin/security", Args: m.securityArgs("delete-internet-password", e)}); err != nil {
		return errStore(stderr, err)
	}
	return nil
}
