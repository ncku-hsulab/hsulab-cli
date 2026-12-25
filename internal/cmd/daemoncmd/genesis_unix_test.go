//go:build !windows

package daemoncmd

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

// A machine that cannot reach Portal gets a line that says so. Any other refusal shows what the daemon said.
func TestInstallGenesisNamesAnUnreachablePortal(t *testing.T) {
	dir, err := os.MkdirTemp("", "hs") // A socket path must be short.
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	endpoint := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", endpoint) //nolint:noctx // closed with the server
	if err != nil {
		t.Fatal(err)
	}
	answer := ""
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(answer))
	})}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()
	for _, c := range []struct{ answer, code, message string }{
		{`{"code":"portal_unreachable","message":"internal"}`, "portal_unreachable", "這台機器連不到 Portal，請檢查網路後再試一次。"},
		{`{"code":"already_enrolled","message":"machine already has a policy"}`, "genesis_rejected", "machine already has a policy"},
	} {
		answer = c.answer
		_, err := InstallGenesis(t.Context(), endpoint, localapi.GenesisRequest{})
		if e := clierr.AsError(err); e == nil || e.Code != c.code || e.Message != c.message {
			t.Errorf("got %v, want %s", err, c.code)
		}
	}
}
