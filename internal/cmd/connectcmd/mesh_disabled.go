//go:build !connect2

package connectcmd

import (
	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
)

func registerMeshDial(*cobra.Command, *cmdutil.Factory) {}
