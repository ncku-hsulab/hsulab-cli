// Package machinecmd implements `hsulab machine`: enrolling machines with hsulabd (over SSH or
// with a device code), listing and removing them through HsuLab Connect, and join tokens.
package machinecmd

import (
	"encoding/json"
	"fmt"
	"net/http"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/devicekey"
)

// newConnect returns a Connect client for the signed-in person. Requests carry Connect tokens that
// the Portal mints for this session (CONNECT-BRIDGE P6).
func newConnect(f *cmdutil.Factory) (*connectapi.ClientWithResponses, error) {
	return connectapi.NewAuthorizedClient(f.HTTP(), connectapi.NewTokens(f.Portal))
}

// apiError turns a non-2xx Connect response into a CLI error with the server's stable code.
func apiError(status int, body []byte) error {
	var problem struct {
		Code    string `json:"code"`
		Title   string `json:"title"`
		Detail  string `json:"detail"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &problem)
	code := problem.Code
	if code == "" {
		code = fmt.Sprintf("http_%d", status)
	}
	msg := problem.Detail
	if msg == "" {
		msg = problem.Title
	}
	if msg == "" {
		msg = problem.Message
	}
	if msg == "" {
		msg = http.StatusText(status)
	}
	exit := clierr.ExitError
	switch status {
	case http.StatusUnauthorized:
		exit = clierr.ExitAuth
	case http.StatusForbidden:
		exit = clierr.ExitForbidden
	case http.StatusConflict:
		exit = clierr.ExitConflict
	case http.StatusNotFound:
		exit = clierr.ExitNotFound
	case http.StatusUnprocessableEntity:
		exit = clierr.ExitInvalid
	case http.StatusTooManyRequests:
		exit = clierr.ExitRateLimited
	}
	return &clierr.Error{Exit: exit, Code: code, Message: msg}
}

// deviceKey is the CLI device key (internal/devicekey), shared with sign-in.
type deviceKey = devicekey.Key

// loadDeviceKey returns the CLI device key for the Portal.
func loadDeviceKey(portal string) (*deviceKey, error) { return devicekey.Load(portal) }
