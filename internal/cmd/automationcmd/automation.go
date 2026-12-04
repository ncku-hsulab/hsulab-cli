// Package automationcmd implements the hidden `hsulab automation` commands for the automation test account.
package automationcmd

import (
	"crypto/ed25519"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/automation"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

var msg = i18n.Register("automationcmd", i18n.Catalog{
	"key_exists": {En: "%s already exists; it was not replaced", Zh: "%s 已存在，沒有覆寫"},
	"other_path": {En: "Choose another path with --out, or remove the old key first", Zh: "請用 --out 指定其他路徑，或先移除舊金鑰"},
	"next":       {En: "Add the public key to the automation account in the Portal, then set %s=%s and %s.", Zh: "請在 Portal 的自動化帳號加入這把公鑰，再設定 %s=%s 和 %s。"},
})

// DefaultKeyFile is where keygen writes when --out is not given.
const DefaultKeyFile = "hsulab-automation.pem"

// NewCmd returns the hidden `hsulab automation`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:    "automation",
		Short:  "Automation test account tools",
		Hidden: true,
	}
	cmd.AddCommand(newKeygenCmd(f))
	return cmd
}

type keyView struct {
	Path      string `json:"path"`
	PublicKey string `json:"publicKey"`
	KeyID     string `json:"keyId"`
}

func newKeygenCmd(f *cmdutil.Factory) *cobra.Command {
	out := DefaultKeyFile
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Create an Ed25519 key for the automation account",
		Long: `Writes a new Ed25519 private key (PKCS#8 PEM, mode 0600) and prints its public key and key ID for the
Portal. An existing file is never replaced.`,
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			view, err := writeKey(out)
			if err != nil {
				return err
			}
			cmdutil.Status(f.IOStreams, "%s", msg.T("next", automation.EnvKey, view.Path, automation.EnvUser))
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(view, func(t *output.Table) {
				t.Field("Key file", view.Path)
				t.Field("Public key", view.PublicKey)
				t.Field("Key ID", view.KeyID)
			})
		},
	}
	cmd.Flags().StringVar(&out, "out", DefaultKeyFile, "where to write the private key")
	return cmd
}

// writeKey creates the key file exclusively, so an existing key is never overwritten.
func writeKey(path string) (keyView, error) {
	key, data, err := automation.Generate()
	if err != nil {
		return keyView{}, err
	}
	file, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return keyView{}, &clierr.Error{Exit: clierr.ExitConflict, Code: "key_exists", Message: msg.T("key_exists", path), Hint: msg.T("other_path")}
	}
	if err != nil {
		return keyView{}, err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return keyView{}, err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return keyView{}, err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	pub := key.Public().(ed25519.PublicKey)
	return keyView{Path: abs, PublicKey: automation.PublicKey(pub), KeyID: automation.KeyID(pub)}, nil
}
