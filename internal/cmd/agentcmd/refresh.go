package agentcmd

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/config"
	"github.com/ncku-hsulab/hsulab-cli/internal/fsutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
	"github.com/ncku-hsulab/hsulab-cli/skills"
)

// The files `agent skill install` wrote are remembered with their hash (installed-skills.json in the settings
// directory), so `hsulab update` can rewrite the copies nobody has edited and leave the others alone.

func recordFile() (string, error) {
	dir, err := config.Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "installed-skills.json"), nil
}

// loadInstalled returns file path → SHA-256 of what the CLI wrote there.
func loadInstalled() (map[string]string, error) {
	path, err := recordFile()
	if err != nil {
		return nil, err
	}
	installed := map[string]string{}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return installed, nil
	}
	if err != nil {
		return nil, err
	}
	return installed, json.Unmarshal(data, &installed)
}

func saveInstalled(installed map[string]string) error {
	path, err := recordFile()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(installed, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, append(data, '\n'), 0o600)
}

func hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// remember records the files that install left in this version's state.
func remember(files []installedFile) error {
	installed, err := loadInstalled()
	if err != nil {
		return err
	}
	for _, f := range files {
		data, err := os.ReadFile(f.Path)
		if err != nil {
			return err
		}
		installed[f.Path] = hash(data)
	}
	return saveInstalled(installed)
}

// Refreshed is what RefreshSkills did.
type Refreshed struct {
	// Refreshed are the files rewritten with this version's skill.
	Refreshed []string `json:"refreshed"`
	// Outdated differ from this version's skill and were not written by the CLI, or were edited since.
	Outdated []string `json:"outdated"`
}

// RefreshSkills brings the installed skills to this version. It writes only files that the CLI installed and
// nobody changed, and forgets the ones that are gone.
func RefreshSkills() (*Refreshed, error) {
	result := &Refreshed{Refreshed: []string{}, Outdated: []string{}}
	installed, err := loadInstalled()
	if err != nil {
		return nil, err
	}
	current := skills.Document()
	changed := false
	for path, written := range installed {
		data, err := os.ReadFile(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			delete(installed, path)
			changed = true
		case err != nil:
			// One file that cannot be read does not hold back the others.
			result.Outdated = append(result.Outdated, path)
		case bytes.Equal(data, current):
			// Brought here by something else, such as a pull: still this version's own text.
			if written != hash(current) {
				installed[path] = hash(current)
				changed = true
			}
		case hash(data) != written:
			result.Outdated = append(result.Outdated, path)
		default:
			if err := fsutil.WriteFileAtomic(path, current, 0o644); err != nil {
				result.Outdated = append(result.Outdated, path)
				continue
			}
			installed[path] = hash(current)
			changed = true
			result.Refreshed = append(result.Refreshed, path)
		}
	}
	// Copies in the usual places that have no record are only reported.
	if home, err := os.UserHomeDir(); err == nil {
		for _, dir := range targets {
			path := filepath.Join(home, dir, skills.Name, "SKILL.md")
			if _, known := installed[path]; known || slices.Contains(result.Outdated, path) {
				continue
			}
			if data, err := os.ReadFile(path); err == nil && !bytes.Equal(data, current) {
				result.Outdated = append(result.Outdated, path)
			}
		}
	}
	slices.Sort(result.Refreshed)
	slices.Sort(result.Outdated)
	if changed {
		return result, saveInstalled(installed)
	}
	return result, nil
}

func newSkillRefreshCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:    "refresh",
		Short:  "Bring installed skills to this version (run by hsulab update)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			result, err := RefreshSkills()
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(result, func(t *output.Table) {
				for _, path := range result.Refreshed {
					t.Field(msg.T("status_updated"), path)
				}
				for _, path := range result.Outdated {
					t.Field(msg.T("status_outdated"), path)
				}
			})
		},
	}
}
