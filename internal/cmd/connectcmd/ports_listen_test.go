package connectcmd

import (
	"errors"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

func TestListenErrorKeepsItsCode(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"in use":         {&localapi.Problem{Code: "local_port_in_use", Message: "x"}, "local_port_in_use"},
		"permission":     {&localapi.Problem{Code: "local_port_permission", Message: "x"}, "local_port_permission"},
		"daemon refusal": {&localapi.Problem{Code: "forbidden", Message: "x"}, "forbidden"},
	} {
		var ce *clierr.Error
		err := listenError(c.err, "127.77.0.2", "22")
		if !errors.As(err, &ce) || ce.Code != c.want {
			t.Errorf("%s: listenError = %v, want code %s", name, err, c.want)
		}
	}
}
