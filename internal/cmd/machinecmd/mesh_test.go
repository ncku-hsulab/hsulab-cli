//go:build connect2

package machinecmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

func meshReviewFixture() (*connectapi.MachineDetail, docs.Policy) {
	owner, id, key := uuid.New(), uuid.New(), "test-key"
	m := &connectapi.MachineDetail{Id: id, Name: "gpu", MachineKeyId: &key, Kind: "PERSONAL", OwnerUserId: &owner}
	now := time.Unix(1800000000, 0)
	doc := docs.Policy{
		Type: docs.PolicyType, Machine: id.String(), Version: 1,
		Enrollment: &docs.Enrollment{KeyID: key, Kind: string(m.Kind), Owner: owner.String(), Name: m.Name},
		Grants: []docs.Grant{
			docs.DefaultGrant("mine", docs.Grantee{Type: "owner-machines"}, docs.Ports{}, now),
			docs.DefaultGrant("status-id", docs.Grantee{Type: "role", ID: "readers"}, docs.Ports{Ranges: []docs.Range{}}, now),
			docs.DefaultGrant("ssh-id", docs.Grantee{Type: "user", ID: "alice", ChainRootKeyID: "test-root"}, docs.Ports{Ranges: []docs.Range{{Proto: "TCP", From: 22, To: 22}, {Proto: "UDP", From: 8090, To: 8100}}}, now),
		},
	}
	doc.Grants[2].DeviceKey = "laptop-key"
	doc.Grants[2].SSHAccounts = []string{"alice-local"}
	return m, doc
}

func TestMeshReview(t *testing.T) {
	m, doc := meshReviewFixture()
	id, owner, key := m.Id, *m.OwnerUserId, *m.MachineKeyId
	raw, err := jcs.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	d := connectapi.PolicyDraft{MachineId: id, Version: 1, Payload: policy.EncodeBase64URL(raw), Challenge: policy.HashBase64URL(raw)}
	got, err := meshDraft(id, m, &d, false)
	if err != nil || !reflect.DeepEqual(got, doc) {
		t.Fatal("unmodified review changed the policy", err)
	}
	edited, err := meshDraft(id, m, &d, true)
	if err != nil || !reflect.DeepEqual(edited.Grants, doc.Grants[1:]) {
		t.Fatal("opt-out changed other grants", err)
	}
	io, in, out, review := iostreams.Test()
	f := &cmdutil.Factory{IOStreams: io}
	if err := confirmMesh(t.Context(), f, got, m); err == nil {
		t.Fatal("noninteractive signing")
	}
	t.Setenv("CI", "")
	io.SetTTY(true)
	in.WriteString("n\n")
	if err := confirmMesh(t.Context(), f, got, m); !errors.Is(err, clierr.ErrCanceled) {
		t.Fatal("confirmation did not cancel", err)
	}
	if out.Len() != 0 {
		t.Fatal("confirmation leaked into structured output")
	}
	for _, text := range []string{m.Name, key, owner.String(), id.String(), meshMsg.T("owner-machines"), meshMsg.T("all"), "status-id", "readers", meshMsg.T("status"), "alice", "TCP 22", "UDP 8090-8100", "alice-local", "test-root", "laptop-key", meshMsg.T("idle", 30)} {
		if !strings.Contains(review.String(), text) {
			t.Errorf("review omitted %q", text)
		}
	}
	for _, change := range []func(*connectapi.PolicyDraft){
		func(d *connectapi.PolicyDraft) { d.MachineId = uuid.New() },
		func(d *connectapi.PolicyDraft) { d.Version++ },
		func(d *connectapi.PolicyDraft) { d.Challenge = "other" },
		func(d *connectapi.PolicyDraft) {
			extra := append([]byte(`{"unknown":true,`), raw[1:]...)
			d.Payload, d.Challenge = policy.EncodeBase64URL(extra), policy.HashBase64URL(extra)
		},
	} {
		mutated := d
		change(&mutated)
		if _, err := meshDraft(id, m, &mutated, false); err == nil {
			t.Fatal("invalid draft accepted")
		}
	}
	m.Name = "different"
	if _, err := meshDraft(id, m, &d, false); err == nil {
		t.Fatal("different machine name accepted")
	}
	cmd, _, err := NewConnectCmd(f).Find([]string{"mesh"})
	if err != nil || cmd.Name() != "mesh" || cmd.Flags().Lookup("sign").DefValue != "false" || cmd.Flags().Lookup("no-owner-access").DefValue != "false" {
		t.Fatal("default invocation must only review")
	}
}

func TestMeshCommitment(t *testing.T) {
	t.Setenv("HSULAB_CONFIG_DIR", t.TempDir())
	t.Setenv("HSULAB_CREDENTIAL_STORE", "file")
	key, err := loadDeviceKey("https://example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	pin, err := key.Pinned()
	if err != nil {
		t.Fatal(err)
	}
	m, doc := meshReviewFixture()
	doc.Salt = policy.EncodeBase64URL(make([]byte, 32))
	raw, err := jcs.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	draft := connectapi.PolicyDraft{MachineId: m.Id, Version: 1, Payload: policy.EncodeBase64URL(raw), Challenge: policy.HashBase64URL(raw)}
	review, err := meshDraft(m.Id, m, &draft, false)
	if err != nil || review.Salt != "" {
		t.Fatal("review retained the server salt", err)
	}
	if err := editOwnerSSH(&review, []string{"alice"}, false); err != nil {
		t.Fatal(err)
	}
	previous := doc.Salt
	for range 2 {
		env, err := signMeshDraft(key, review)
		if err != nil || len(env.Signatures) != 1 {
			t.Fatal("expected one signature", err)
		}
		payload, err := policy.DecodeBase64URL(env.Payload)
		var signed docs.Policy
		if err != nil || json.Unmarshal(payload, &signed) != nil {
			t.Fatal("missing full policy")
		}
		salt, err := policy.DecodeBase64URL(signed.Salt)
		if err != nil || len(salt) != 32 || signed.Salt == previous || review.Salt != "" {
			t.Fatal("missing or reused salt")
		}
		previous = signed.Salt
		want := review
		want.Salt = signed.Salt
		canonical, err := jcs.Marshal(want)
		if err != nil || !bytes.Equal(payload, canonical) {
			t.Fatal("signed policy differs from review")
		}
		verified, err := docs.VerifyPolicy(env, identity.Authority{Keys: []policy.PinnedKey{pin}}, review.Machine, docs.Head{})
		if err != nil || verified.Head().Hash != policy.HashBase64URL(payload) {
			t.Fatal("commitment or policy head verification failed", err)
		}
	}
}

func TestMeshOwnerSSH(t *testing.T) {
	now := time.Unix(1800000000, 0)
	owner := docs.DefaultGrant("owner", docs.Grantee{Type: "owner-machines"}, docs.Ports{}, now)
	owner.SSHAccounts = []string{"previous"}
	other := docs.DefaultGrant("others", docs.Grantee{Type: "role", ID: "researchers"}, docs.Ports{All: true}, now)
	other.SSHAccounts = []string{"other-account"}
	personal := &docs.Enrollment{Kind: "PERSONAL"}
	doc := docs.Policy{Enrollment: personal, Grants: []docs.Grant{other, owner}}
	if err := editOwnerSSH(&doc, []string{"alice,bob", "guest"}, false); err != nil {
		t.Fatal(err)
	}
	want := owner
	want.SSHAccounts = []string{"alice", "bob", "guest"}
	if !reflect.DeepEqual(doc.Grants, []docs.Grant{other, want}) {
		t.Fatal("unexpected permissions change")
	}
	if err := editOwnerSSH(&doc, nil, true); err != nil {
		t.Fatal(err)
	}
	want.SSHAccounts = nil
	if !reflect.DeepEqual(doc.Grants, []docs.Grant{other, want}) {
		t.Fatal("clearing SSH changed other permissions")
	}
	device, partial := owner, owner
	device.DeviceKey = "laptop"
	partial.Ports = docs.Ports{Ranges: []docs.Range{{Proto: "TCP", From: 22, To: 22}}}
	for _, grants := range [][]docs.Grant{{other}, {owner, owner}, {owner, device}, {device}, {partial}} {
		for _, clearSSH := range []bool{false, true} {
			accounts := []string{"alice"}
			if clearSSH {
				accounts = nil
			}
			input := docs.Policy{Enrollment: personal, Grants: append([]docs.Grant(nil), grants...)}
			if err := editOwnerSSH(&input, accounts, clearSSH); err == nil || !reflect.DeepEqual(input.Grants, grants) {
				t.Fatal("missing, ambiguous or restricted grant was modified")
			}
		}
	}
	for _, accounts := range [][]string{nil, {""}, {"guest,"}, {"--bad"}, {"alice,bob", "alice"}, {"a b"}, {"a\nb"}} {
		if err := editOwnerSSH(&doc, accounts, false); err == nil || !reflect.DeepEqual(doc.Grants, []docs.Grant{other, want}) {
			t.Fatalf("accepted invalid SSH accounts %q", accounts)
		}
	}
	for _, flags := range [][]string{{"--owner-ssh-account=alice", "--clear-owner-ssh"}, {"--no-owner-access", "--owner-ssh-account=alice"}, {"--clear-owner-ssh", "--no-owner-access"}} {
		cmd, _, err := NewConnectCmd(&cmdutil.Factory{}).Find([]string{"mesh"})
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.ParseFlags(flags); err != nil {
			t.Fatal(err)
		}
		if err := cmd.ValidateFlagGroups(); err == nil {
			t.Fatalf("conflicting flags accepted: %v", flags)
		}
	}
}

// The draft names the command that applies it, with the same flags.
func TestMeshSignCommand(t *testing.T) {
	io, _, _, _ := iostreams.Test()
	parent := NewConnectCmd(&cmdutil.Factory{IOStreams: io})
	cmd, rest, err := parent.Find([]string{"mesh", "gpu1", "--role", "Lab member", "--role-port", "TCP:445", "--role-port", "UDP:53", "--no-idle-expiry"})
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.ParseFlags(rest); err != nil {
		t.Fatal(err)
	}
	want := "machine mesh gpu1 --no-idle-expiry --role 'Lab member' --role-port TCP:445 --role-port UDP:53 --sign"
	if got := signCommand(cmd, cmd.Flags().Arg(0)); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if got := shellWord("it's"); got != `'it'\''s'` {
		t.Fatal(got)
	}
}

// A program can tell a draft from a signed policy; the policy's own fields stay where they were.
func TestMeshJSONSaysDraft(t *testing.T) {
	m, doc := meshReviewFixture()
	streams, _, out, _ := iostreams.Test()
	printer, err := output.New(streams, output.Options{Format: "json"})
	if err != nil {
		t.Fatal(err)
	}
	if err := printMeshPolicy(printer, meshDraftView{Policy: doc, Draft: true, SignCommand: "hsulab connect machine mesh gpu --sign"}, doc, m); err != nil {
		t.Fatal(err)
	}
	var got, plain map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["draft"] != true || got["signCommand"] != "hsulab connect machine mesh gpu --sign" {
		t.Fatalf("%s", out)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &plain); err != nil {
		t.Fatal(err)
	}
	delete(got, "draft")
	delete(got, "signCommand")
	if !reflect.DeepEqual(got, plain) {
		t.Fatalf("the policy changed shape: %v", got)
	}
	raw, err = json.Marshal(meshSignedView{PolicyHead: connectapi.PolicyHead{HeadHash: "h", MachineId: m.Id, Version: 3}})
	if err != nil || !strings.Contains(string(raw), `"draft":false`) || !strings.Contains(string(raw), `"version":3`) {
		t.Fatalf("%s %v", raw, err)
	}
}
