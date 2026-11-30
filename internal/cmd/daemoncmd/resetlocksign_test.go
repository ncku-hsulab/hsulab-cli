package daemoncmd

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

type fakeSigner struct {
	got localapi.ResetLockRequest
	out json.RawMessage
	err error
}

func (f *fakeSigner) ResetLock(_ context.Context, req localapi.ResetLockRequest) (json.RawMessage, error) {
	f.got = req
	return f.out, f.err
}

// The root step reads {"signers": [...]} from stdin and writes exactly the signed envelope to stdout.
func TestRunResetLockSignPassesRequestAndEnvelope(t *testing.T) {
	signed := []byte(`{"payload":"e30","signatures":[]}`)
	s := &fakeSigner{out: signed}
	var out bytes.Buffer
	in := strings.NewReader(`{"signers":[{"userId":"u1","chainRootKeyId":"sha256:` + strings.Repeat("0", 64) + `"}]}`)
	if err := runResetLockSign(context.Background(), s, in, &out); err != nil {
		t.Fatal(err)
	}
	if len(s.got.Signers) != 1 || s.got.Signers[0].UserID != "u1" {
		t.Fatalf("signer got %+v", s.got)
	}
	if out.String() != string(signed) {
		t.Fatalf("stdout = %q", out.String())
	}
}

func TestRunResetLockSignRejectsBadRequest(t *testing.T) {
	var out bytes.Buffer
	if err := runResetLockSign(context.Background(), &fakeSigner{}, strings.NewReader("not json"), &out); err == nil || out.Len() != 0 {
		t.Fatalf("bad request: err %v, stdout %q", err, out.String())
	}
}
