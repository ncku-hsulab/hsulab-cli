// Package configcmd implements `hsulab config`.
package configcmd

import (
	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/config"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// NewCmd returns `hsulab config`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Show or change CLI settings",
		Long: `Settings:
  portal           Portal origin (default ` + config.DefaultPortal + `; $HSULAB_PORTAL overrides)
  update_notifier  daily new-version notice on terminals: true or false
  output           default output format: table, json or yaml`,
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "Show all settings",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			cfg, err := f.Config()
			if err != nil {
				return err
			}
			values := map[string]string{}
			for _, key := range config.Keys {
				values[key], _ = cfg.Get(key)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(values, func(t *output.Table) {
				for _, key := range config.Keys {
					t.Field(key, values[key])
				}
				t.Field("file", cfg.Path())
			})
		},
	}, &cobra.Command{
		Use:   "get <key>",
		Short: "Print one setting",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := f.Config()
			if err != nil {
				return err
			}
			value, err := cfg.Get(args[0])
			if err != nil {
				return clierr.UsageError("%v", err)
			}
			cmd.Println(value)
			return nil
		},
	}, &cobra.Command{
		Use:   "set <key> <value>",
		Short: "Change one setting",
		Args:  cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			cfg, err := f.Config()
			if err != nil {
				return err
			}
			if err := cfg.Set(args[0], args[1]); err != nil {
				return clierr.UsageError("%v", err)
			}
			return cfg.Save()
		},
	})
	return cmd
}
