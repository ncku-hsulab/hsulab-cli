package smbcmd

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// secretStore is the desktop's password store (the freedesktop Secret Service: GNOME Keyring, KWallet, KeePassXC).
type secretStore interface {
	get(attributes map[string]string) (string, bool)
	set(label string, attributes map[string]string, secret string) error
	remove(attributes map[string]string) error
}

// gioMounter is the Linux desktop: the file manager's own SMB mounts (gvfs), as the person, without sudo.
type gioMounter struct {
	run     runner
	secrets secretStore
	item    loginItem
	// exists reports whether a path is there. gvfs shows a new mount to programs a moment after gio returns.
	exists func(path string) bool
}

func (*gioMounter) method() string                  { return "gio" }
func (*gioMounter) readsBack() bool                 { return true }
func (*gioMounter) preflight(context.Context) error { return nil }
func (g *gioMounter) autostart(on bool) error       { return g.item.set(on) }
func (g *gioMounter) autostartReady(*entry) bool    { return g.item.ready() }

// gioDomain is what gvfs assumes when none is given. Naming it keeps gvfs from asking.
func gioDomain(e *entry) string {
	if e.Domain == "" {
		return "WORKGROUP"
	}
	return e.Domain
}

// attributes are the ones the file manager stores and looks up for a network password, so it finds this one too.
func (g *gioMounter) attributes(e *entry) map[string]string {
	return map[string]string{
		"xdg:schema": "org.gnome.keyring.NetworkPassword", "protocol": "smb",
		"server": e.Host, "user": e.User, "domain": gioDomain(e),
	}
}

func gioURL(e *entry, name string) string {
	return "smb://" + url.PathEscape(gioDomain(e)) + ";" + url.PathEscape(e.User) + "@" + e.Host + "/" + url.PathEscape(name)
}

func (g *gioMounter) password(_ context.Context, e *entry) (string, bool) {
	if !e.Credential {
		return "", false
	}
	return g.secrets.get(g.attributes(e))
}

func (g *gioMounter) mounted(ctx context.Context, e *entry) (map[string]string, error) {
	out, stderr, err := g.run(ctx, command{Name: "gio", Args: []string{"mount", "-l"}})
	if err != nil {
		return nil, fmt.Errorf("list mounts: %w: %s", err, strings.TrimSpace(stderr))
	}
	found := map[string]string{}
	for line := range strings.SplitSeq(out, "\n") {
		// Mount(0): projects on nas -> smb://WORKGROUP;me@nas/projects/
		i := strings.LastIndex(line, "-> smb://")
		if i < 0 {
			continue
		}
		u, err := url.Parse(strings.TrimSpace(line[i+3:]))
		if err != nil || !strings.EqualFold(u.Hostname(), e.Host) {
			continue
		}
		user := u.User.Username()
		if _, after, ok := strings.Cut(user, ";"); ok {
			user = after
		}
		name := strings.Trim(u.Path, "/")
		if strings.EqualFold(user, e.User) && name != "" {
			found[strings.ToLower(name)] = g.path(ctx, e, name)
		}
	}
	return found, nil
}

// path is where programs find the mounted folder. gvfs shows it below the session's runtime directory; without its
// FUSE part only the URL works, in the file manager.
func (g *gioMounter) path(ctx context.Context, e *entry, name string) string {
	out, _, err := g.run(ctx, command{Name: "gio", Args: []string{"info", "-a", "standard::type", gioURL(e, name)}})
	if err == nil {
		for line := range strings.SplitSeq(out, "\n") {
			if p, ok := strings.CutPrefix(strings.TrimSpace(line), "local path: "); ok {
				return p
			}
		}
	}
	return gioURL(e, name)
}

// newPath waits up to three seconds for the path of a mount that was just made.
func (g *gioMounter) newPath(ctx context.Context, e *entry, name string) string {
	for range 15 {
		if path := g.path(ctx, e, name); strings.HasPrefix(path, "/") && g.exists(path) {
			return path
		}
		select {
		case <-ctx.Done():
		case <-time.After(200 * time.Millisecond):
		}
	}
	return g.path(ctx, e, name)
}

func (g *gioMounter) connect(ctx context.Context, e *entry, password string) error {
	if password == "" {
		stored, ok := g.password(ctx, e)
		if !ok {
			return errLogin(e.User, nil)
		}
		password = stored
	} else if current, ok := g.secrets.get(g.attributes(e)); !ok || current != password {
		if err := g.secrets.set(e.Host, g.attributes(e), password); err != nil {
			return errStore(err.Error(), err)
		}
		e.KeepCredential = e.KeepCredential || ok && !e.Credential
		e.Credential = true
	} else if !e.Credential {
		e.Credential, e.KeepCredential = true, true // the file manager already had this password
	}
	return g.mountMissing(ctx, e, password)
}

func (g *gioMounter) mountMissing(ctx context.Context, e *entry, password string) error {
	now, err := g.mounted(ctx, e)
	if err != nil {
		return err
	}
	var missing error // a folder that no longer exists does not hold back the others
	for i := range e.Folders {
		f := &e.Folders[i]
		if path, ok := now[strings.ToLower(f.Name)]; ok {
			f.Path = path
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		// gio asks for the password on its input. A second question (a refused password) meets the end of it.
		_, stderr, err := g.run(ctx, command{Name: "gio", Args: []string{"mount", gioURL(e, f.Name)}, Stdin: password + "\n"})
		if err != nil {
			err = gioError(e, f.Name, stderr, err)
			if clierr.AsError(err).Exit != clierr.ExitNotFound {
				return err
			}
			missing = err
			continue
		}
		f.Path, f.Ours = g.newPath(ctx, e, f.Name), true
	}
	return missing
}

func gioError(e *entry, name, detail string, err error) error {
	low := strings.ToLower(detail)
	switch {
	case strings.Contains(low, "permission denied"), strings.Contains(low, "password"), strings.Contains(low, "login"):
		return errLogin(e.User, err)
	case strings.Contains(low, "no such file"), strings.Contains(low, "invalid argument"):
		return errNoFolder(name, err)
	}
	return errMount(name, detail, err)
}

func (g *gioMounter) disconnect(ctx context.Context, e *entry) error {
	now, err := g.mounted(ctx, e)
	if err != nil {
		return err
	}
	for _, f := range e.Folders {
		if _, ok := now[strings.ToLower(f.Name)]; !ok || !f.Ours {
			continue
		}
		if _, stderr, err := g.run(ctx, command{Name: "gio", Args: []string{"mount", "-u", gioURL(e, f.Name)}}); err != nil {
			return errBusy(f.Path, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr)))
		}
	}
	if !e.Credential || e.KeepCredential {
		return nil
	}
	if err := g.secrets.remove(g.attributes(e)); err != nil {
		return &clierr.Error{Exit: clierr.ExitError, Code: "credential_store_failed", Message: msg.T("store_failed", err.Error()), Err: err}
	}
	return nil
}
