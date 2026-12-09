package machinecmd

import (
	"errors"
	"net/http"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// A 429 from Connect (enrollment code lookups and creations, PROTOCOL.md 12.21 F10) is one short zh-Hant line.
func TestRateLimitIsOneShortLine(t *testing.T) {
	err := apiError(http.StatusTooManyRequests, []byte(`{"code":"rate_limited","detail":"10 lookups per minute per user"}`))
	var e *clierr.Error
	if !errors.As(err, &e) || e.Exit != clierr.ExitRateLimited || e.Code != "rate_limited" || e.Message != "嘗試次數太多，請等一分鐘再試" {
		t.Fatalf("err = %+v", err)
	}
}
