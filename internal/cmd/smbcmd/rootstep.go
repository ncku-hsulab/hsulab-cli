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

	"github.com/gofrs/flock"
	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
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
	Made      []string `json:"made,omitempty"`  // remove: the directories earlier applies created
	Source    string   `json:"source"`          // this computer's Mesh address, the only one the kernel may connect from
	Autostart bool     `json:"autostart"`
	UID       int      `json:"uid"`
	GID       int      `json:"gid"`
	Account   string   `json:"account"` // the local account, for a second person on the same computer
}

// rootResult is what it prints.
type rootResult struct {
	Paths map[string]string `json:"paths,omitempty"`
	// Failed are the folders that did not connect while others did.
	Failed map[string]rootResult `json:"failed,omitempty"`
	// Made are the directories this run created.
	Made    []string        `json:"made,omitempty"`
	Code    string          `json:"code,omitempty"`
	Exit    clierr.ExitCode `json:"exit,omitempty"`
	Message string          `json:"message,omitempty"`
	Hint    string          `json:"hint,omitempty"`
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
	lock        string
	systemd     bool
}

func systemRoot() rootStep {
	info, err := os.Stat("/run/systemd/system")
	return rootStep{ //nolint:gosec // paths, not credentials
		run: runCommand, fstab: "/etc/fstab", credentials: "/etc/hsulab/smb", mountRoot: "/mnt", mounts: "/proc/self/mounts",
		lock:    "/run/hsulab-smb.lock",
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
	if ip, err := netip.ParseAddr(r.Host); err != nil || ip.Zone() != "" {
		return bad("host")
	}
	if ip, err := netip.ParseAddr(r.Source); err != nil || ip.Zone() != "" {
		return bad("source")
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

// fstabEntry is one entry of fstab, read as mount(8) reads it: fields separated by any white space.
type fstabEntry struct {
	source, path string
	options      []string
	line         string
}

func parseFstab(text []byte) []fstabEntry {
	var out []fstabEntry
	for line := range strings.SplitSeq(string(text), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || strings.HasPrefix(f[0], "#") {
			continue
		}
		e := fstabEntry{source: fstabUnescape(f[0]), path: filepath.Clean(fstabUnescape(f[1])), line: line}
		if len(f) > 3 {
			e.options = strings.Split(f[3], ",")
		}
		out = append(out, e)
	}
	return out
}

// uses reports whether an entry mounts at dir or below it.
func uses(entries []fstabEntry, dir string) bool {
	return slices.ContainsFunc(entries, func(e fstabEntry) bool { return e.path == dir || strings.HasPrefix(e.path, dir+"/") })
}

// ownBlock is what is between the marks of r.
func ownBlock(fstab []byte, r rootRequest) []byte {
	_, rest, ok := bytes.Cut(fstab, []byte(fstabBegin(r)+"\n"))
	if !ok {
		return nil
	}
	own, _, _ := bytes.Cut(rest, []byte(fstabEnd(r)))
	return own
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
// computer can open them. srcaddr holds the kernel to Connect whenever it connects, also later by itself: without
// this computer's Mesh address on an interface there is no connection, so the password goes nowhere while hsulabd is
// down. ntlmsspi signs the session; every SMB 2.1 server must accept that.
func (s rootStep) options(r rootRequest, credentials string) []string {
	return []string{
		"credentials=" + fstabEscape(credentials), fmt.Sprintf("uid=%d", r.UID), fmt.Sprintf("gid=%d", r.GID), "forceuid", "forcegid",
		"file_mode=0600", "dir_mode=0700", "nosuid", "nodev", "soft", "iocharset=utf8", "vers=default",
		"sec=ntlmsspi", "srcaddr=" + r.Source,
	}
}

func (s rootStep) do(ctx context.Context, r rootRequest) (rootResult, error) {
	if err := r.check(); err != nil {
		return rootResult{}, err
	}
	// Two people on one computer share fstab and the directories below /mnt.
	lock := flock.New(s.lock)
	wait, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if ok, err := lock.TryLockContext(wait, 200*time.Millisecond); !ok {
		return rootResult{}, &clierr.Error{Exit: clierr.ExitConflict, Code: "mounts_busy", Message: msg.T("busy"), Hint: msg.T("hint_busy"), Err: err}
	}
	defer func() { _ = lock.Unlock() }()
	if r.Action == "remove" {
		return rootResult{}, s.remove(ctx, r)
	}
	return s.apply(ctx, r)
}

func (s rootStep) readFstab() ([]byte, error) {
	data, err := os.ReadFile(s.fstab)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

// makeDir creates one directory and notes it in res. mode is set explicitly, whatever the umask.
func makeDir(res *rootResult, dir string, mode os.FileMode) error {
	if err := os.Mkdir(dir, mode); errors.Is(err, fs.ErrExist) {
		return nil
	} else if err != nil {
		return err
	}
	res.Made = append(res.Made, dir)
	return os.Chmod(dir, mode)
}

// unmake removes directories of made that are empty, the inner ones first.
func unmake(made []string) {
	for _, dir := range slices.Backward(slices.Sorted(slices.Values(made))) {
		_ = os.Remove(dir)
	}
}

func (s rootStep) apply(ctx context.Context, r rootRequest) (rootResult, error) {
	res := rootResult{Paths: map[string]string{}, Failed: map[string]rootResult{}}
	fstab, err := s.readFstab()
	if err != nil {
		return res, err
	}
	base, err := s.base(r, fstab)
	if err != nil {
		return res, err
	}
	own := map[string]string{}
	for _, e := range parseFstab(ownBlock(fstab, r)) {
		own[e.path] = e.line
	}
	file := filepath.Join(s.credentials, r.key())
	hadFile := fileExists(file)
	if r.Password == "" && !hadFile {
		return res, errLogin(r.User, nil)
	}
	previous, _ := os.ReadFile(file)
	if r.Password != "" {
		if err := s.writeCredentials(&res, file, r); err != nil {
			return res, err
		}
	}
	lines := map[string]string{}
	failed, err := eachFolder(r.Folders, func(name string) error {
		path := filepath.Join(base, name)
		line := s.fstabLine(r, name, path, file)
		if err := s.tryMount(ctx, &res, r, name, path, file, own[path] == line); err != nil {
			return err
		}
		res.Paths[name], lines[name] = path, line
		return nil
	})
	if len(res.Paths) == 0 {
		// A password the server refused must not replace one that worked, and a first setup leaves nothing behind.
		if hadFile {
			_ = fsutil.WriteFileAtomic(file, previous, 0o600)
		} else {
			_ = os.Remove(file)
		}
		unmake(res.Made)
		res.Made = nil
		for _, name := range r.Folders {
			if err == nil {
				err = failed[name]
			}
		}
		return res, err
	}
	for name, cause := range failed {
		res.Failed[name] = rootResult{}.with(cause)
		// A folder that worked before and only does not answer now keeps its entry.
		if line, ok := own[filepath.Join(base, name)]; ok && !gone(cause) {
			lines[name] = line
		}
	}
	var block []string
	if r.Autostart {
		for _, name := range r.Folders {
			if line, ok := lines[name]; ok {
				block = append(block, line)
			}
		}
	} else {
		// The kernel keeps the session of a mounted folder: nothing needs the file any more.
		if err := os.Remove(file); err != nil {
			return res, err
		}
		s.dropEmpty(append(slices.Clone(r.Made), res.Made...))
	}
	if err := s.writeFstab(ctx, r, block); err != nil {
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
	block := ownBlock(fstab, r)
	own := parseFstab(block)
	others := parseFstab(bytes.Replace(fstab, block, nil, 1))
	choices := []string{filepath.Join(s.mountRoot, r.Machine)}
	if r.Account != "" {
		choices = append(choices, filepath.Join(s.mountRoot, r.Machine+"-"+r.Account))
	}
	for _, dir := range choices {
		if uses(others, dir) {
			continue
		}
		if uses(own, dir) {
			return dir, nil
		}
		info, err := os.Lstat(dir)
		if errors.Is(err, fs.ErrNotExist) {
			return dir, nil
		}
		if err != nil {
			return "", err
		}
		if info.IsDir() && s.ours(dir, r) {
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
			if !strings.HasPrefix(source, "//"+r.Host+"/") || !s.mountedFor(path, r) {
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

func (s rootStep) mountedFor(path string, r rootRequest) bool {
	f := s.mountLine(path)
	return f != nil && slices.Contains(strings.Split(f[3], ","), fmt.Sprintf("uid=%d", r.UID))
}

// writeCredentials writes the file only root can read. The directory above belongs to all of HsuLab: sshd's helper
// reads files there as nobody, so it stays open to everyone.
func (s rootStep) writeCredentials(res *rootResult, file string, r rootRequest) error {
	shared := filepath.Dir(s.credentials)
	if err := makeDir(res, shared, 0o755); err != nil {
		return err
	}
	info, err := os.Lstat(shared)
	if err != nil {
		return err
	}
	if info.IsDir() && info.Mode().Perm() == 0o700 && ownedByThisUser(info) {
		if err := os.Chmod(shared, 0o755); err != nil { //nolint:gosec // see above: nothing secret lies in it directly
			return err
		}
	}
	if err := makeDir(res, s.credentials, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(s.credentials, 0o700); err != nil { //nolint:gosec // a directory needs its x bit
		return err
	}
	text := "username=" + r.User + "\npassword=" + r.Password + "\n"
	if r.Domain != "" {
		text += "domain=" + r.Domain + "\n"
	}
	return fsutil.WriteFileAtomic(file, []byte(text), 0o600)
}

// tryMount mounts the folder directly, which reports a wrong password or name at once; an automount only shows it in
// the journal later. same: fstab has exactly this entry already.
func (s rootStep) tryMount(ctx context.Context, res *rootResult, r rootRequest, name, path, credentials string, same bool) error {
	if watched := s.automounted(path); r.Password == "" && (watched && r.Autostart && same || !watched && s.mountedFor(path, r)) {
		return nil // connected with the stored password already
	}
	if err := s.release(ctx, path); err != nil {
		return err
	}
	made := len(res.Made)
	if err := os.MkdirAll(s.mountRoot, 0o755); err != nil { //nolint:gosec // /mnt, where a system lacks it
		return err
	}
	for _, dir := range []string{filepath.Dir(path), path} {
		if err := makeDir(res, dir, 0o755); err != nil {
			return err
		}
	}
	err := s.mountNow(ctx, r, name, path, credentials)
	if err != nil {
		unmake(res.Made[made:])
		res.Made = res.Made[:made]
	}
	return err
}

func (s rootStep) mountNow(ctx context.Context, r rootRequest, name, path, credentials string) error {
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

// writeFstab saves the file with the new block, keeping a copy of the previous content next to it. It reads the file
// again: mounting takes a while, and what others wrote meanwhile stays.
func (s rootStep) writeFstab(ctx context.Context, r rootRequest, lines []string) error {
	old, err := s.readFstab()
	if err != nil {
		return err
	}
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
		path, ok := paths[name]
		if !ok || s.automounted(path) {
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

// remove undoes apply: the mounts, the block, the credentials file, and the directories apply made.
func (s rootStep) remove(ctx context.Context, r rootRequest) error {
	for _, path := range r.Paths {
		if s.owned(path, r) {
			if err := s.release(ctx, path); err != nil {
				return err
			}
		}
	}
	if err := s.writeFstab(ctx, r, nil); err != nil {
		return err
	}
	if now, err := s.readFstab(); err == nil && !strings.Contains(string(now), "# BEGIN hsulab connect smb ") {
		_ = os.Remove(s.fstab + backupSuffix)
	}
	if err := os.Remove(filepath.Join(s.credentials, r.key())); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	unmake(slices.DeleteFunc(slices.Clone(r.Made), func(dir string) bool {
		return !s.owned(dir, r) && !s.owned(filepath.Join(dir, "x"), r)
	}))
	s.dropEmpty(r.Made)
	return nil
}

// dropEmpty removes the credentials directory once nobody has a file in it, and the shared one above it if made says
// that setup created it.
func (s rootStep) dropEmpty(made []string) {
	_ = os.Remove(s.credentials)
	if shared := filepath.Dir(s.credentials); slices.Contains(made, shared) {
		_ = os.Remove(shared)
	}
}

// owned limits remove to the two directories apply can choose.
func (s rootStep) owned(path string, r rootRequest) bool {
	dir := filepath.Dir(path)
	if filepath.Clean(path) != path || (dir != filepath.Join(s.mountRoot, r.Machine) && (r.Account == "" || dir != filepath.Join(s.mountRoot, r.Machine+"-"+r.Account))) {
		return false
	}
	return s.mountLine(path) == nil || s.mountedFor(path, r)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
