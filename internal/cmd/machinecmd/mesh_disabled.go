//go:build !connect2

package machinecmd

import (
	"context"

	"github.com/spf13/cobra"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
)

func registerMesh(*cobra.Command, *cmdutil.Factory) {}

func joinMesh(context.Context, *cmdutil.Factory, *connectapi.ClientWithResponses, string) (bool, error) {
	return false, nil
}
