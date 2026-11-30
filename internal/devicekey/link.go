package devicekey

import (
	"os"
	"path/filepath"

	"github.com/ncku-hsulab/hsulab-cli/internal/config"
)

// SaveLink keeps this computer's signed device link (the link document and its passkey signature)
// in the CLI's config directory, so a failed upload can be retried. The file is owner-only.
func SaveLink(data []byte) error {
	dir, err := config.Dir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "device-link.json"), data, 0o600)
}
