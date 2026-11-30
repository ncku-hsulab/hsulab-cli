package connectcmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
)

// errMountsUnavailable means Connect does not serve PUT /me/mounts (yet). The caller then keeps only
// the per-device override, which is the local fallback (PROTOCOL 12.1, "Contract additions").
var errMountsUnavailable = errors.New("connect mounts endpoint unavailable")

// setMountPreference stores this person's preference for one service on every device, through
// PUT /me/mounts/{machineId}/{service} {enabled} (D10). The request goes through the authorized
// generated client's HTTP doer and request editors, so the bearer token is attached the same way as
// for every other Connect call.
func setMountPreference(ctx context.Context, f *cmdutil.Factory, machineID, service string, enabled bool) error {
	api, err := connectClient(f)
	if err != nil {
		return err
	}
	c, ok := api.ClientInterface.(*connectapi.Client)
	if !ok {
		return errors.New("connect client has an unexpected type")
	}
	body, err := json.Marshal(map[string]bool{"enabled": enabled})
	if err != nil {
		return err
	}
	target := strings.TrimSuffix(c.Server, "/") + "/me/mounts/" + url.PathEscape(machineID) + "/" + url.PathEscape(service)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for _, edit := range c.RequestEditors {
		if err := edit(ctx, req); err != nil {
			return err
		}
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented {
		return errMountsUnavailable
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return apiError(resp.StatusCode, raw)
}

// toggleMount applies on|off: Connect first (all devices), then this device's override so the
// change takes effect here even when Connect is unavailable. It returns a note for the user when
// only the local override was stored.
func toggleMount(ctx context.Context, f *cmdutil.Factory, machineID, service string, enable bool) (string, error) {
	switch err := setMountPreference(ctx, f, machineID, service, enable); {
	case err == nil:
		return "", nil
	case errors.Is(err, errMountsUnavailable):
		return "Connect has no per-person mount setting yet: only this computer was changed.", nil
	default:
		var e *clierr.Error
		if errors.As(err, &e) {
			return "", err
		}
		return "", fmt.Errorf("set the mount in HsuLab Connect: %w", err)
	}
}
