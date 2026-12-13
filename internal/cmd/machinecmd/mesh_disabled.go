//go:build !connect2

package machinecmd

import (
	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
)

func registerMesh(*cobra.Command, *cmdutil.Factory) {}
