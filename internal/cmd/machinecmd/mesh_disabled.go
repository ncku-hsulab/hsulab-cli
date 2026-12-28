//go:build !connect2

package machinecmd

import (
	"context"

	"github.com/spf13/cobra"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
)

func registerPersonalAdd(*cobra.Command, *addRequest)                        {}
func guidedPersonal(context.Context, *cmdutil.Factory) (bool, string, error) { return false, "", nil }
func personalLogin(context.Context, *cmdutil.Factory) (string, error)        { return "", nil }
func finishPersonal(context.Context, *cmdutil.Factory, *connectapi.ClientWithResponses, *deviceKey, string, string) error {
	return nil
}
func registerMesh(*cobra.Command, *cmdutil.Factory) {}

// This build signs no Mesh policy.
func planGateway(context.Context, *cmdutil.Factory, *connectapi.ClientWithResponses, signerKey, *connectapi.MachineDetail, int) (func(context.Context) error, error) {
	return nil, nil
}

func withdrawGateway(context.Context, *connectapi.ClientWithResponses, signerKey, *connectapi.MachineDetail, string, int) (bool, error) {
	return false, nil
}

func joinMesh(context.Context, *cmdutil.Factory, *connectapi.ClientWithResponses, string) (bool, error) {
	return false, nil
}
