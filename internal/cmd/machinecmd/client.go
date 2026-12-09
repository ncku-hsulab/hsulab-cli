// Package machinecmd implements `hsulab connect machine`: enrolling machines with hsulabd (over SSH or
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
	text := problem.Detail
	if text == "" {
		text = problem.Title
	}
	if text == "" {
		text = problem.Message
	}
	if text == "" {
		text = http.StatusText(status)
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
		// Enrollment codes allow a few lookups and creations a minute (PROTOCOL.md 12.21 F10): one short line.
		exit, text = clierr.ExitRateLimited, msg.T("too_many_tries")
	}
	return &clierr.Error{Exit: exit, Code: code, Message: text}
}

// deviceKey is the CLI device key (internal/devicekey), shared with sign-in.
type deviceKey = devicekey.Key

// loadDeviceKey returns the CLI device key for the Portal.
func loadDeviceKey(portal string) (*deviceKey, error) { return devicekey.Load(portal) }
