package core

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// A policy from the relay is answered with PolicyResult, so Connect knows where it stands (the
// dashboard's 已生效 waits for it). A rejected one says so with its stable code, never free text.
func TestPolicyAnsweredWithPolicyResult(t *testing.T) {
	store, err := policystore.Open(filepath.Join(t.TempDir(), "policy.json"), "", "", nil,
		policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}})
	if err != nil {
		t.Fatal(err)
	}
	id, signer := testSigner(t, "")
	d := New(Deps{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Policy: store, Reports: signer})
	var sent []*controlv1.Envelope
	send := func(env *controlv1.Envelope) { sent = append(sent, env) }
	env := &controlv1.Envelope{Body: &controlv1.Envelope_Policy{Policy: &controlv1.Policy{Envelope: []byte(`{"payload":"e30","signatures":[]}`)}}}
	if done, err := d.handle(context.Background(), env, send, make(chan struct{}, 1)); done || err != nil {
		t.Fatalf("handle done=%v err=%v", done, err)
	}
	if len(sent) != 1 {
		t.Fatalf("sent %d messages, want one PolicyResult", len(sent))
	}
	rep, raw := verifyReport(t, id, sent[0])
	var res controlv1.PolicyResult
	if err := proto.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	if rep.Kind != "policy_result" || res.Ok || res.ErrorCode == "" {
		t.Fatalf("report %s %v, want a refused policy_result with a code", rep.Kind, &res)
	}
}
