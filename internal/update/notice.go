package update

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/config"
)

// checkInterval limits release lookups to one a day.
const checkInterval = 24 * time.Hour

type state struct {
	CheckedAt time.Time `json:"checkedAt"`
	Latest    string    `json:"latest"`
	URL       string    `json:"url"`
}

func statePath() (string, error) {
	dir, err := config.Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "update-state.json"), nil
}

// Notice returns a one-line message when a newer release exists, or "". It queries GitHub
// at most once per checkInterval and never installs anything.
func Notice(ctx context.Context, client *http.Client, current string, now time.Time) string {
	path, err := statePath()
	if err != nil {
		return ""
	}
	s := state{}
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &s)
	}
	if now.Sub(s.CheckedAt) >= checkInterval {
		release, err := Latest(ctx, client)
		if err != nil {
			return ""
		}
		s = state{CheckedAt: now, Latest: release.Tag, URL: release.URL}
		if data, err := json.Marshal(s); err == nil {
			_ = config.WriteFileAtomic(path, data, 0o600)
		}
	}
	if !Newer(current, s.Latest) {
		return ""
	}
	return fmt.Sprintf("\nA new hsulab release is available: %s → %s\nRun `hsulab update` to install it (%s)", current, s.Latest, s.URL)
}
