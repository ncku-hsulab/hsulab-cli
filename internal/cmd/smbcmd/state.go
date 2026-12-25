package smbcmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/config"
	"github.com/ncku-hsulab/hsulab-cli/internal/fsutil"
)

// smbPort is the only port the systems' own SMB clients use everywhere.
const smbPort = 445

// folder is one shared folder that setup connected.
type folder struct {
	Name string `json:"name"`
	Path string `json:"path,omitempty"`
	// Ours is false for a mount that was already there: uninstall leaves it.
	Ours bool `json:"ours"`
}

// entry is what setup did for one machine: enough to repeat it at login and to undo exactly that. It never holds the
// password.
type entry struct {
	MachineID string `json:"machineId"`
	Machine   string `json:"machine"`
	Host      string `json:"host"`
	// Source is this computer's Mesh address; the Linux kernel connects from it and from no other.
	Source    string   `json:"source,omitempty"`
	User      string   `json:"user"`
	Domain    string   `json:"domain,omitempty"`
	Folders   []folder `json:"folders"`
	Autostart bool     `json:"autostart"`
	// Refused is true once the server refused the stored password. Nothing uses it again before the next setup:
	// a server blocks a computer that keeps trying.
	Refused bool `json:"refused,omitempty"`
	// Credential is true once setup stored the password. KeepCredential marks one that replaced an item the person
	// already had: it stays after uninstall.
	Credential     bool `json:"credential"`
	KeepCredential bool `json:"keepCredential,omitempty"`
	// Made lists the directories the Linux root step created: uninstall removes these and no other.
	Made []string `json:"made,omitempty"`
	// Method names the mounter that made this entry, so a desktop entry is not undone as a server one.
	Method string `json:"method"`
}

func (e *entry) names() []string {
	out := make([]string, 0, len(e.Folders))
	for _, f := range e.Folders {
		out = append(out, f.Name)
	}
	return out
}

// folder returns the record of name, adding it when it is new.
func (e *entry) folder(name string) *folder {
	for i := range e.Folders {
		if strings.EqualFold(e.Folders[i].Name, name) {
			return &e.Folders[i]
		}
	}
	e.Folders = append(e.Folders, folder{Name: name})
	return &e.Folders[len(e.Folders)-1]
}

// drop forgets a folder.
func (e *entry) drop(name string) {
	e.Folders = slices.DeleteFunc(e.Folders, func(f folder) bool { return strings.EqualFold(f.Name, name) })
}

// account is DOMAIN\user, or the user alone.
func (e *entry) account() string { return joinAccount(e.Domain, e.User) }

func joinAccount(domain, user string) string {
	if domain == "" {
		return user
	}
	return domain + `\` + user
}

// splitAccount reads DOMAIN\user.
func splitAccount(s string) (domain, user string) {
	if d, u, ok := strings.Cut(s, `\`); ok {
		return d, u
	}
	return "", s
}

// validAccount refuses what would change the meaning of a credentials file, a Keychain command or a URL.
func validAccount(s string) bool {
	domain, user := splitAccount(s)
	bad := func(s string) bool {
		return strings.ContainsAny(s, "\"'\\/;:,@%") || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
	}
	return user != "" && !strings.HasPrefix(user, "-") && !bad(user) && !bad(domain)
}

// validFolder refuses names that are not one share: separators, traversal and control characters.
func validFolder(s string) bool {
	return s != "" && s != "." && s != ".." && len(s) <= 80 && !strings.ContainsAny(s, `/\"`) &&
		!strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// state is the file of entries in the config directory.
type state struct {
	path    string
	Entries []*entry `json:"machines"`
}

func statePath() (string, error) {
	dir, err := config.Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "connect-smb.json"), nil
}

func loadState(path string) (*state, error) {
	s := &state{path: path}
	data, err := fsutil.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return s, nil
}

func (s *state) save() error {
	if len(s.Entries) == 0 {
		return fsutil.Remove(s.path)
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return config.WriteFileAtomic(s.path, append(data, '\n'), 0o600)
}

// find returns the entry of a machine by ID or name.
func (s *state) find(ref string) *entry {
	for _, e := range s.Entries {
		if e.MachineID == ref {
			return e
		}
	}
	for _, e := range s.Entries {
		if e.Machine == ref {
			return e
		}
	}
	return nil
}

func (s *state) put(e *entry) {
	s.drop(e.MachineID)
	s.Entries = append(s.Entries, e)
}

func (s *state) drop(id string) {
	s.Entries = slices.DeleteFunc(s.Entries, func(e *entry) bool { return e.MachineID == id })
}

func (s *state) autostart() bool {
	return slices.ContainsFunc(s.Entries, func(e *entry) bool { return e.Autostart })
}
