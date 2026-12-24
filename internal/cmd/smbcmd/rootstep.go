package smbcmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/connectview"
	"github.com/ncku-hsulab/hsulab-cli/internal/fsutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/names"
)

// rootRequest is what the root step reads from stdin. It is checked again there: root writes nothing that was not
// built from these fields.
type rootRequest struct {
	Action    string   `json:"action"` // apply or remove
	MachineID string   `json:"machineId"`
	Machine   string   `json:"machine"`
	Host      string   `json:"host"`
	User      string   `json:"user"`
	Domain    string   `json:"domain,omitempty"`
	Password  string   `json:"password,omitempty"` // empty keeps the stored one
	Folders   []string `json:"folders"`
	Paths     []string `json:"paths,omitempty"` // remove: what an earlier apply returned
	Autostart bool     `json:"autostart"`
	UID       int      `json:"uid"`
	GID       int      `json:"gid"`
	Account   string   `json:"account"` // the local account, for a second person on the same computer
}

// rootResult is what it prints.
type rootResult struct {
	Paths   map[string]string `json:"paths,omitempty"`
	Code    string            `json:"code,omitempty"`
	Exit    clierr.ExitCode   `json:"exit,omitempty"`
	Message string            `json:"message,omitempty"`
	Hint    string            `json:"hint,omitempty"`
}

func (r rootResult) err() error {
	if r.Code == "" {
		return nil
	}
	return &clierr.Error{Exit: r.Exit, Code: r.Code, Message: r.Message, Hint: r.Hint}
}

func (r rootResult) with(err error) rootResult {
	e := clierr.AsError(err)
	r.Code, r.Exit, r.Message, r.Hint = e.Code, e.Exit, e.Error(), e.Hint
	return r
}

// backupSuffix names the copy of /etc/fstab made before an edit.
const backupSuffix = ".hsulab-backup"

// rootStep holds the paths and tools of the root step, so tests run it in a temporary directory.
type rootStep struct {
	run         runner
	fstab       string
	credentials string // directory of root-only credentials files
	mountRoot   string
	mounts      string
	systemd     bool
}

func systemRoot() rootStep {
	info, err := os.Stat("/run/systemd/system")
	return rootStep{ //nolint:gosec // paths, not credentials
		run: runCommand, fstab: "/etc/fstab", credentials: "/etc/hsulab/smb", mountRoot: "/mnt", mounts: "/proc/self/mounts",
		systemd: err == nil && info.IsDir(),
	}
}

func (r rootRequest) check() error {
	bad := func(what string) error {
		return clierr.UsageError("%s", msg.T("bad_request", what))
	}
	if _, err := uuid.Parse(r.MachineID); err != nil {
		return bad("machineId")
	}
	if !names.ValidLabel(r.Machine) {
		return bad("machine")
	}
	if _, err := netip.ParseAddr(r.Host); err != nil && r.Host != r.Machine+"."+connectview.Suffix {
		return bad("host")
	}
	if !validAccount(joinAccount(r.Domain, r.User)) {
		return bad("user")
	}
	if strings.ContainsAny(r.Password, "\r\n\x00") {
		return bad("password")
	}
	if r.UID < 0 || r.GID < 0 || (r.Account != "" && strings.ContainsAny(r.Account, "/\\ \t\n")) || strings.HasPrefix(r.Account, ".") {
		return bad("account")
	}
	for _, f := range r.Folders {
		if !validFolder(f) {
			return bad("folder")
		}
	}
	return nil
}

// key names this person's setup of this machine on this computer.
func (r rootRequest) key() string { return fmt.Sprintf("%s-%d", r.MachineID, r.UID) }

func fstabBegin(r rootRequest) string { return "# BEGIN hsulab connect smb " + r.key() }
func fstabEnd(r rootRequest) string   { return "# END hsulab connect smb " + r.key() }

// fstabEscape writes a field of /etc/fstab: white space and backslashes as octal.
func fstabEscape(s string) string {
	return strings.NewReplacer(`\`, `\134`, " ", `\040`, "\t", `\011`, "\n", `\012`, "#", `\043`).Replace(s)
}

func fstabUnescape(s string) string {
	return strings.NewReplacer(`\134`, `\`, `\040`, " ", `\011`, "\t", `\012`, "\n", `\043`, "#").Replace(s)
}

// editFstab replaces the marked block of r with lines, or removes it when there are none. Everything outside the
// block keeps its bytes. A block without its end is an error: guessing could drop someone's entries.
func editFstab(old []byte, r rootRequest, lines []string) ([]byte, error) {
	begin, end := fstabBegin(r)+"\n", fstabEnd(r)+"\n"
	before, rest, found := strings.Cut(string(old), begin)
	after := ""
	if found {
		var closed bool
		if _, after, closed = strings.Cut(rest, end); !closed {
			return nil, &clierr.Error{Exit: clierr.ExitError, Code: "fstab_block_broken", Message: msg.T("fstab_block_broken", fstabBegin(r))}
		}
	}
	if len(lines) == 0 {
		return []byte(before + after), nil
	}
	if !found && before != "" && !strings.HasSuffix(before, "\n") {
		before += "\n"
	}
	return []byte(before + begin + strings.Join(lines, "\n") + "\n" + end + after), nil
}

// options are the mount options both forms share. The files belong to the person and no other account of this
// computer can open them.
func (s rootStep) options(r rootRequest, credentials string) []string {
	return []string{
		"credentials=" + fstabEscape(credentials), fmt.Sprintf("uid=%d", r.UID), fmt.Sprintf("gid=%d", r.GID), "forceuid", "forcegid",
		"file_mode=0600", "dir_mode=0700", "nosuid", "nodev", "soft", "iocharset=utf8", "vers=default",
	}
}

func (s rootStep) do(ctx context.Context, r rootRequest) (rootResult, error) {
	if err := r.check(); err != nil {
		return rootResult{}, err
	}
	if r.Action == "remove" {
		return rootResult{}, s.remove(ctx, r)
	}
	return s.apply(ctx, r)
}

func (s rootStep) apply(ctx context.Context, r rootRequest) (rootResult, error) {
	res := rootResult{Paths: map[string]string{}}
	old, err := os.ReadFile(s.fstab)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return res, err
	}
	base, err := s.base(r, old)
	if err != nil {
		return res, err
	}
	file := filepath.Join(s.credentials, r.key())
	hadFile := fileExists(file)
	if r.Password == "" && !hadFile {
		return res, errLogin(r.User, nil)
	}
	previous, _ := os.ReadFile(file)
	if r.Password != "" {
		if err := writeCredentials(file, r); err != nil {
			return res, err
		}
	}
	// A password the server refused must not replace one that worked, and a first setup leaves nothing behind.
	undo := func() {
		if hadFile {
			_ = fsutil.WriteFileAtomic(file, previous, 0o600)
		} else {
			_ = os.Remove(file)
			s.dropEmpty()
		}
	}
	var lines []string
	for _, name := range r.Folders {
		path := filepath.Join(base, name)
		if err := s.tryMount(ctx, r, name, path, file); err != nil {
			undo()
			_ = os.Remove(path)
			_ = os.Remove(base)
			return res, err
		}
		res.Paths[name] = path
		lines = append(lines, s.fstabLine(r, name, path, file))
	}
	if !r.Autostart {
		// The kernel keeps the session of a mounted folder, so nothing needs the file any more.
		if err := os.Remove(file); err != nil {
			return res, err
		}
		s.dropEmpty()
		lines = nil
	}
	if err := s.writeFstab(ctx, old, r, lines); err != nil {
		return res, err
	}
	if r.Autostart && s.systemd {
		return res, s.startAutomounts(ctx, r, res.Paths)
	}
	return res, nil
}

// base is the directory that holds the mount points: /mnt/<machine>, or /mnt/<machine>-<account> when another person
// or something else already uses it.
func (s rootStep) base(r rootRequest, fstab []byte) (string, error) {
	own := ""
	if _, rest, ok := strings.Cut(string(fstab), fstabBegin(r)+"\n"); ok {
		own, _, _ = strings.Cut(rest, fstabEnd(r))
	}
	choices := []string{filepath.Join(s.mountRoot, r.Machine)}
	if r.Account != "" {
		choices = append(choices, filepath.Join(s.mountRoot, r.Machine+"-"+r.Account))
	}
	for _, dir := range choices {
		if strings.Contains(own, " "+fstabEscape(dir)+"/") {
			return dir, nil
		}
		info, err := os.Lstat(dir)
		if errors.Is(err, fs.ErrNotExist) {
			return dir, nil
		}
		if err != nil {
			return "", err
		}
		if !info.IsDir() || strings.Contains(string(fstab), " "+fstabEscape(dir)+"/") || strings.Contains(string(fstab), " "+fstabEscape(dir)+" ") {
			continue
		}
		if s.ours(dir, r) {
			return dir, nil
		}
	}
	return "", &clierr.Error{Exit: clierr.ExitConflict, Code: "mount_path_in_use", Message: msg.T("path_in_use", choices[0])}
}

// ours reports whether everything in dir is an empty directory or a mount of the same host: the leftovers of a mount
// without a login connection.
func (s rootStep) ours(dir string, r rootRequest) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		if source := s.source(path); source != "" {
			if !strings.HasPrefix(source, "//"+r.Host+"/") || !s.mountedFor(path, r.UID) {
				return false
			}
			continue
		}
		if inside, err := os.ReadDir(path); err != nil || len(inside) > 0 {
			return false
		}
	}
	return true
}

// mountLine returns the kernel's cifs entry at path.
func (s rootStep) mountLine(path string) []string {
	data, _ := os.ReadFile(s.mounts)
	var found []string
	for line := range strings.SplitSeq(string(data), "\n") {
		if f := strings.Fields(line); len(f) > 3 && fstabUnescape(f[1]) == path && (f[2] == "cifs" || f[2] == "smb3") {
			found = f
		}
	}
	return found
}

// automounted reports whether systemd watches path.
func (s rootStep) automounted(path string) bool {
	data, _ := os.ReadFile(s.mounts)
	for line := range strings.SplitSeq(string(data), "\n") {
		if f := strings.Fields(line); len(f) > 2 && f[2] == "autofs" && fstabUnescape(f[1]) == path {
			return true
		}
	}
	return false
}

func (s rootStep) source(path string) string {
	if f := s.mountLine(path); f != nil {
		return fstabUnescape(f[0])
	}
	return ""
}

func (s rootStep) mountedFor(path string, uid int) bool {
	f := s.mountLine(path)
	return f != nil && slices.Contains(strings.Split(f[3], ","), fmt.Sprintf("uid=%d", uid))
}

func writeCredentials(file string, r rootRequest) error {
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(filepath.Dir(file), 0o700); err != nil { //nolint:gosec // a directory needs its x bit
		return err
	}
	text := "username=" + r.User + "\npassword=" + r.Password + "\n"
	if r.Domain != "" {
		text += "domain=" + r.Domain + "\n"
	}
	return fsutil.WriteFileAtomic(file, []byte(text), 0o600)
}

// tryMount mounts the folder directly, which reports a wrong password or name at once; an automount only shows it in
// the journal later.
func (s rootStep) tryMount(ctx context.Context, r rootRequest, name, path, credentials string) error {
	if watched := s.automounted(path); r.Password == "" && (watched && r.Autostart || !watched && s.mountedFor(path, r.UID)) {
		return nil // connected with the stored password already
	}
	if err := s.release(ctx, path); err != nil {
		return err
	}
	if err := os.MkdirAll(path, 0o755); err != nil { //nolint:gosec // an empty mount point; the mounted folder is 0700
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	_, stderr, err := s.run(ctx, command{Name: "mount", Args: []string{
		"-t", "cifs", "//" + r.Host + "/" + name, path, "-o", strings.Join(s.options(r, credentials), ","),
	}})
	if err == nil {
		return nil
	}
	switch {
	case strings.Contains(stderr, "error(13)"), strings.Contains(stderr, "error(126)"), strings.Contains(stderr, "error(127)"), strings.Contains(stderr, "error(128)"), strings.Contains(stderr, "error(129)"):
		return errLogin(r.User, err)
	case strings.Contains(stderr, "error(2)"):
		return errNoFolder(name, err)
	}
	line, _, _ := strings.Cut(strings.TrimSpace(stderr), "\n")
	return errMount(name, line, err)
}

// release takes a mount and its automount off path.
func (s rootStep) release(ctx context.Context, path string) error {
	if s.systemd {
		if unit, err := s.unit(ctx, path); err == nil {
			_, _, _ = s.run(ctx, command{Name: "systemctl", Args: []string{"stop", unit}})
		}
	}
	if s.mountLine(path) == nil {
		return nil
	}
	if _, stderr, err := s.run(ctx, command{Name: "umount", Args: []string{path}}); err != nil {
		return errBusy(path, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr)))
	}
	return nil
}

func (s rootStep) unit(ctx context.Context, path string) (string, error) {
	out, stderr, err := s.run(ctx, command{Name: "systemd-escape", Args: []string{"--path", "--suffix=automount", path}})
	if err != nil {
		return "", fmt.Errorf("systemd-escape: %w: %s", err, strings.TrimSpace(stderr))
	}
	return strings.TrimSpace(out), nil
}

// fstabLine is one entry. systemd mounts the folder when it is first opened, so a machine that is away never delays
// the boot; without systemd the folder mounts with the other network file systems.
func (s rootStep) fstabLine(r rootRequest, name, path, credentials string) string {
	options := append(s.options(r, credentials), "nofail", "_netdev")
	if s.systemd {
		options = append(options, "noauto", "x-systemd.automount", "x-systemd.mount-timeout=30")
	}
	return strings.Join([]string{fstabEscape("//" + r.Host + "/" + name), fstabEscape(path), "cifs", strings.Join(options, ","), "0", "0"}, " ")
}

// writeFstab saves the file with the new block, keeping a copy of the previous content next to it.
func (s rootStep) writeFstab(ctx context.Context, old []byte, r rootRequest, lines []string) error {
	next, err := editFstab(old, r, lines)
	if err != nil {
		return err
	}
	if bytes.Equal(old, next) {
		return nil
	}
	mode := os.FileMode(0o644)
	if info, err := os.Stat(s.fstab); err == nil {
		mode = info.Mode().Perm()
	}
	if err := fsutil.WriteFileAtomic(s.fstab+backupSuffix, old, mode); err != nil {
		return err
	}
	if err := fsutil.WriteFileDurable(s.fstab, next, mode); err != nil {
		return err
	}
	if s.systemd {
		if _, stderr, err := s.run(ctx, command{Name: "systemctl", Args: []string{"daemon-reload"}}); err != nil {
			return fmt.Errorf("systemctl daemon-reload: %w: %s", err, strings.TrimSpace(stderr))
		}
	}
	return nil
}

func (s rootStep) startAutomounts(ctx context.Context, r rootRequest, paths map[string]string) error {
	for _, name := range r.Folders {
		path := paths[name]
		if s.automounted(path) {
			continue
		}
		// systemd refuses to watch a path that is mounted already.
		if s.mountLine(path) != nil {
			if _, stderr, err := s.run(ctx, command{Name: "umount", Args: []string{path}}); err != nil {
				return errBusy(path, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr)))
			}
		}
		unit, err := s.unit(ctx, path)
		if err != nil {
			return err
		}
		if _, stderr, err := s.run(ctx, command{Name: "systemctl", Args: []string{"start", unit}}); err != nil {
			return errMount(name, stderr, err)
		}
	}
	return nil
}

// remove undoes apply: the mounts, the block, the credentials file and the empty mount points.
func (s rootStep) remove(ctx context.Context, r rootRequest) error {
	old, err := os.ReadFile(s.fstab)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, path := range r.Paths {
		if !s.owned(path, r) {
			continue
		}
		if err := s.release(ctx, path); err != nil {
			return err
		}
		_ = os.Remove(path) // only when empty
		_ = os.Remove(filepath.Dir(path))
	}
	if err := s.writeFstab(ctx, old, r, nil); err != nil {
		return err
	}
	if now, err := os.ReadFile(s.fstab); err == nil && !strings.Contains(string(now), "# BEGIN hsulab connect smb ") {
		_ = os.Remove(s.fstab + backupSuffix)
	}
	if err := os.Remove(filepath.Join(s.credentials, r.key())); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	s.dropEmpty()
	return nil
}

// dropEmpty removes the credentials directory and the one above it once nothing is left in them.
func (s rootStep) dropEmpty() {
	_ = os.Remove(s.credentials)
	_ = os.Remove(filepath.Dir(s.credentials))
}

// owned limits remove to the two directories apply can choose.
func (s rootStep) owned(path string, r rootRequest) bool {
	dir := filepath.Dir(path)
	if filepath.Clean(path) != path || (dir != filepath.Join(s.mountRoot, r.Machine) && (r.Account == "" || dir != filepath.Join(s.mountRoot, r.Machine+"-"+r.Account))) {
		return false
	}
	return s.mountLine(path) == nil || s.mountedFor(path, r.UID)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
