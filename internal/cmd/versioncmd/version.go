// Package versioncmd implements `hsulab version`.
package versioncmd

import (
	"runtime"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/build"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// NewCmd returns `hsulab version`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Show the CLI version",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			info := map[string]string{
				"version": build.Version, "commit": build.Commit, "date": build.Date,
				"os": runtime.GOOS, "arch": runtime.GOARCH, "go": runtime.Version(),
			}
			return printer.Print(info, func(t *output.Table) {
				t.Field(msg.T("label_version"), build.Version)
				if build.Commit != "" {
					t.Field(msg.T("label_commit"), build.Commit)
				}
				if build.Date != "" {
					t.Field(msg.T("label_built"), build.Date)
				}
				t.Field(msg.T("label_platform"), runtime.GOOS+"/"+runtime.GOARCH)
			})
		},
	}
}
