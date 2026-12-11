package connectcmd

import (
	"errors"
	"fmt"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// A refused or failed handshake keeps its stable reason; the other failures keep the code they carry.
func TestReasonOfClassifiesTheFailure(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"refused by the machine": {fmt.Errorf("%w: stream closed before the responder answered", noise.ErrRefused), "machine_refused"},
		"handshake failed":       {fmt.Errorf("%w: bad mac", noise.ErrHandshake), "handshake_failed"},
		"plain failure":          {errors.New("relay closed"), "connect_failed"},
		"clierr keeps its code":  {&clierr.Error{Exit: clierr.ExitError, Code: "device_not_ready"}, "device_not_ready"},
		"nothing":                {nil, ""},
	} {
		if got := reasonOf(c.err); got != c.want {
			t.Errorf("%s: reasonOf = %q, want %q", name, got, c.want)
		}
	}
}
