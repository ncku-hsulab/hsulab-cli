package forward

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/names"
)

// BeginMarker and EndMarker delimit the managed block. The text is fixed: other tools and the
// uninstall path find the block by it.
const (
	BeginMarker = "# BEGIN hsulab-connect (managed by hsulabd, do not edit)"
	EndMarker   = "# END hsulab-connect"
)

// ErrBlockUnterminated means a BEGIN line has no END line. The file is left untouched rather
// than guessing where the block ends.
var ErrBlockUnterminated = errors.New("forward: hosts managed block has no END line; file left unchanged")

// HostLine is one name in the managed block.
type HostLine struct {
	Addr string
	Name string
}

// HostsPath returns the hosts file for goos under root (root is empty on a real system).
func HostsPath(goos, root string) string {
	if goos == "windows" {
		sysRoot := os.Getenv("SystemRoot")
		if sysRoot == "" {
			sysRoot = `C:\Windows`
		}
		if root != "" {
			return filepath.Join(root, "System32", "drivers", "etc", "hosts")
		}
		return filepath.Join(sysRoot, "System32", "drivers", "etc", "hosts")
	}
	if root == "" {
		return "/etc/hosts"
	}
	return filepath.Join(root, "etc", "hosts")
}

// DefaultEOL is the line ending for a new block when the file has none to copy.
func DefaultEOL(goos string) string {
	if goos == "windows" {
		return "\r\n"
	}
	return "\n"
}

// EditHosts returns content with the managed block replaced by lines. An empty lines removes the
// block. eolAdded says whether an earlier edit appended a line ending before the block (see
// State.HostsEOLAdded); the returned flag is the value to store next. The output is a pure
// function of its inputs, so applying the same lines twice changes nothing.
func EditHosts(content []byte, lines []HostLine, eolAdded bool, defaultEOL string) ([]byte, bool, error) {
	eol := detectEOL(content, defaultEOL)
	base, err := stripBlock(content)
	if err != nil {
		return nil, eolAdded, err
	}
	// Every line is checked before anything is written: one bad name leaves the hosts file untouched.
	for _, l := range lines {
		if err := checkHostLine(l); err != nil {
			return nil, eolAdded, err
		}
	}
	if len(lines) == 0 {
		// Undo the line ending this tool appended, so uninstall restores the original bytes.
		if eolAdded && len(base) < len(content) && bytes.HasSuffix(bytes.TrimSpace(content), []byte(EndMarker)) && bytes.HasSuffix(base, []byte(eol)) {
			base = base[:len(base)-len(eol)]
		}
		return base, false, nil
	}
	if len(base) > 0 && !bytes.HasSuffix(base, []byte("\n")) {
		base = append(base, eol...)
		eolAdded = true
	} else if len(base) == 0 {
		eolAdded = false
	}
	out := append([]byte(nil), base...)
	out = append(out, renderBlock(lines, eol)...)
	return out, eolAdded, nil
}

// checkHostLine accepts only an address and a name made of DNS labels under Suffix. Nothing else reaches the
// hosts file, because the file is root-owned and a newline or '#' in a name would write other entries.
func checkHostLine(l HostLine) error {
	addr, err := netip.ParseAddr(l.Addr)
	if err != nil || !addr.IsLoopback() {
		return fmt.Errorf("forward: hosts address %q is not a loopback address", l.Addr)
	}
	if !strings.HasSuffix(l.Name, "."+Suffix) {
		return fmt.Errorf("forward: hosts name %q is not under %s", l.Name, Suffix)
	}
	for _, label := range strings.Split(strings.TrimSuffix(l.Name, "."+Suffix), ".") {
		if !names.ValidLabel(label) {
			return fmt.Errorf("forward: hosts name %q has an invalid label", l.Name)
		}
	}
	return nil
}

// renderBlock returns the managed block, names sorted for stable output. The lines must have passed checkHostLine.
func renderBlock(lines []HostLine, eol string) []byte {
	sorted := append([]HostLine(nil), lines...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Name != sorted[j].Name {
			return sorted[i].Name < sorted[j].Name
		}
		return sorted[i].Addr < sorted[j].Addr
	})
	var b strings.Builder
	b.WriteString(BeginMarker + eol)
	seen := map[string]bool{}
	for _, l := range sorted {
		key := l.Addr + " " + l.Name
		if seen[key] {
			continue
		}
		seen[key] = true
		b.WriteString(key + eol)
	}
	b.WriteString(EndMarker + eol)
	return []byte(b.String())
}

// detectEOL returns CRLF when the file already uses it, LF when it uses LF, and defaultEOL for an
// empty file.
func detectEOL(content []byte, defaultEOL string) string {
	switch {
	case bytes.Contains(content, []byte("\r\n")):
		return "\r\n"
	case bytes.Contains(content, []byte("\n")):
		return "\n"
	}
	return defaultEOL
}

// stripBlock removes every managed block. Lines are compared without their line endings.
func stripBlock(content []byte) ([]byte, error) {
	if !bytes.Contains(content, []byte(BeginMarker)) {
		return content, nil
	}
	pieces := bytes.SplitAfter(content, []byte("\n"))
	out := make([]byte, 0, len(content))
	for i := 0; i < len(pieces); i++ {
		if trimLine(pieces[i]) != BeginMarker {
			out = append(out, pieces[i]...)
			continue
		}
		j := i + 1
		for j < len(pieces) && trimLine(pieces[j]) != EndMarker {
			if trimLine(pieces[j]) == BeginMarker {
				return nil, ErrBlockUnterminated
			}
			j++
		}
		if j == len(pieces) {
			return nil, ErrBlockUnterminated
		}
		i = j
	}
	return out, nil
}

func trimLine(p []byte) string { return strings.TrimSpace(string(p)) }

// HostsFile edits a hosts file on disk.
type HostsFile struct {
	Path       string
	GOOS       string
	DefaultEOL string
}

// Update brings the managed block to lines. It reports whether the file changed. A changed file is
// replaced atomically: the new content is written to a temporary file in the same directory and
// renamed over the original, so a crash leaves either the old or the new file.
func (h HostsFile) Update(lines []HostLine, eolAdded bool) (changed, newEOLAdded bool, err error) {
	content, err := os.ReadFile(h.Path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, eolAdded, err
	}
	eol := h.DefaultEOL
	if eol == "" {
		eol = DefaultEOL(h.GOOS)
	}
	next, nextFlag, err := EditHosts(content, lines, eolAdded, eol)
	if err != nil {
		return false, eolAdded, err
	}
	if bytes.Equal(next, content) {
		return false, nextFlag, nil
	}
	mode := fs.FileMode(0o644)
	if fi, err := os.Stat(h.Path); err == nil {
		mode = fi.Mode().Perm()
	}
	if err := writeReplace(h.Path, next, mode); err != nil {
		return false, eolAdded, fmt.Errorf("write %s: %w", h.Path, err)
	}
	return true, nextFlag, nil
}

// writeReplace writes data to a temporary file beside path, syncs it and renames it over path.
func writeReplace(path string, data []byte, mode fs.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".hosts.hsulab-tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, mode); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// CleanupTemp removes temporary files left by a crash during writeReplace.
func CleanupTemp(path string) {
	matches, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".hosts.hsulab-tmp-*"))
	for _, m := range matches {
		_ = os.Remove(m)
	}
}
