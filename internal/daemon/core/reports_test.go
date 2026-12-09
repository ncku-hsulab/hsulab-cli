package core

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/inventory"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/machinereport"
)

// testSigner returns the machine key and a signer for it, persisting its sequence at path ("" keeps it in memory).
func testSigner(t *testing.T, path string) (*keys.Identity, *machinereport.Signer) {
	t.Helper()
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := machinereport.Open(path, uuid.NewString(), id, func() time.Time { return time.Unix(1_800_000_000, 0) })
	if err != nil {
		t.Fatal(err)
	}
	return id, signer
}

// verifyReport checks a machine report frame against the machine key and returns the report and the legacy message
// its body carries, as the bytes of the protobuf field.
func verifyReport(t *testing.T, id *keys.Identity, env *controlv1.Envelope) (policy.MachineReport, []byte) {
	t.Helper()
	raw := env.GetMachineReport()
	if raw == nil {
		t.Fatalf("frame %T is not a machine report", env.GetBody())
	}
	pinned, err := id.PinnedKey()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := policy.DecodeEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := policy.Verifier{}.VerifyMachineReport(signed, pinned)
	if err != nil {
		t.Fatalf("report does not verify: %v", err)
	}
	var body struct {
		Protobuf string `json:"protobuf"`
	}
	if err := json.Unmarshal(rep.Body, &body); err != nil {
		t.Fatal(err)
	}
	msg, err := base64.StdEncoding.DecodeString(body.Protobuf)
	if err != nil {
		t.Fatal(err)
	}
	return rep, msg
}

// The inventory report carries the legacy Inventory message, unchanged.
func TestInventoryReportCarriesTheLegacyMessage(t *testing.T) {
	id, signer := testSigner(t, "")
	d := New(Deps{Reports: signer})
	want := inventoryMessage(inventory.Inventory{
		Hash: "abc", CPUModel: "Xeon", CPUCores: 8,
		GPUs: []inventory.GPU{{Name: "H100", MemoryTotal: 80 << 30}},
	})
	var sent []*controlv1.Envelope
	d.sendReport(func(env *controlv1.Envelope) { sent = append(sent, env) }, "inventory", want)
	rep, raw := verifyReport(t, id, sent[0])
	var got controlv1.Inventory
	if err := proto.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if rep.Kind != "inventory" || !proto.Equal(&got, want) {
		t.Fatalf("kind %s got %v", rep.Kind, &got)
	}
}

// A refused policy is reported as a signed policy result with its stable code.
func TestPolicyResultReportIsSigned(t *testing.T) {
	id, signer := testSigner(t, "")
	d := New(Deps{Reports: signer})
	var sent []*controlv1.Envelope
	d.sendReport(func(env *controlv1.Envelope) { sent = append(sent, env) }, "policy_result",
		&controlv1.PolicyResult{Version: 4, Ok: false, ErrorCode: "bad_signature"})
	rep, raw := verifyReport(t, id, sent[0])
	var got controlv1.PolicyResult
	if err := proto.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if rep.Kind != "policy_result" || got.Version != 4 || got.Ok || got.ErrorCode != "bad_signature" {
		t.Fatalf("kind %s result %v", rep.Kind, &got)
	}
}

// Metrics samples are signed too, and a full queue drops them without blocking.
func TestMetricsAreSignedAndNeverBlock(t *testing.T) {
	id, signer := testSigner(t, "")
	d := New(Deps{Reports: signer})
	out := make(chan *controlv1.Envelope, 1)
	d.sendMetrics(out, &controlv1.Metrics{CpuPercent: 12})
	d.sendMetrics(out, &controlv1.Metrics{CpuPercent: 13}) // queue full: dropped, not blocked
	env := <-out
	rep, _ := verifyReport(t, id, env)
	if rep.Kind != "metrics" {
		t.Fatalf("kind %s", rep.Kind)
	}
	select {
	case <-out:
		t.Fatal("a second sample was queued past the full queue")
	default:
	}
}

// Login accounts and account names are cut at the bounds and empty names are dropped.
func TestSshdReportBounds(t *testing.T) {
	st := &controlv1.SshdStatus{Listening: true}
	for i := 0; i < maxLoginAccounts+5; i++ {
		st.LoginAccounts = append(st.LoginAccounts, "u")
	}
	st.LoginAccounts = append(st.LoginAccounts, "")
	for i := 0; i < maxSshdAccounts+5; i++ {
		st.Accounts = append(st.Accounts, &controlv1.SshAccountPresence{Username: "a"})
	}
	out := sshdReport(st)
	if len(out.LoginAccounts) != maxLoginAccounts || len(out.Accounts) != maxSshdAccounts || !out.Listening {
		t.Fatalf("logins %d accounts %d", len(out.LoginAccounts), len(out.Accounts))
	}
}

// A daemon without a signer sends no unsigned fallback frame.
func TestNoSignerSendsNothing(t *testing.T) {
	d := New(Deps{})
	var sent []*controlv1.Envelope
	d.sendReport(func(env *controlv1.Envelope) { sent = append(sent, env) }, "command_result", &controlv1.CommandResult{Id: "c"})
	if len(sent) != 0 {
		t.Fatalf("sent %d frames without a signer", len(sent))
	}
}

// Report numbers keep increasing across a restart.
func TestReportNumbersContinueAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seq.json")
	id, signer := testSigner(t, path)
	d := New(Deps{Reports: signer})
	var sent []*controlv1.Envelope
	send := func(env *controlv1.Envelope) { sent = append(sent, env) }
	d.sendReport(send, "command_result", &controlv1.CommandResult{Id: "a"})
	first, _ := verifyReport(t, id, sent[0])

	again, err := machinereport.Open(path, first.MachineID, id, func() time.Time { return time.Unix(1_800_000_000, 0) })
	if err != nil {
		t.Fatal(err)
	}
	New(Deps{Reports: again}).sendReport(send, "command_result", &controlv1.CommandResult{Id: "b"})
	second, _ := verifyReport(t, id, sent[1])
	if second.Seq <= first.Seq || second.Kind != "command_result" {
		t.Fatalf("after restart seq %d, want above %d", second.Seq, first.Seq)
	}
}

// signerFor returns a signer for the machine key id, with its sequence in memory.
func signerFor(t *testing.T, id *keys.Identity) *machinereport.Signer {
	t.Helper()
	signer, err := machinereport.Open("", uuid.NewString(), id, nil)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// reportFrame returns the kind and the legacy message bytes of a signed report frame. ok is false for any other frame.
// It does not verify the signature; tests that need that call verifyReport.
func reportFrame(env *controlv1.Envelope) (kind string, msg []byte, ok bool) {
	if env.GetMachineReport() == nil {
		return "", nil, false
	}
	signed, err := policy.DecodeEnvelope(env.GetMachineReport())
	if err != nil {
		return "", nil, false
	}
	payload, err := policy.DecodeBase64URL(signed.Payload)
	if err != nil {
		return "", nil, false
	}
	var rep policy.MachineReport
	if err := json.Unmarshal(payload, &rep); err != nil {
		return "", nil, false
	}
	var body struct {
		Protobuf string `json:"protobuf"`
	}
	if err := json.Unmarshal(rep.Body, &body); err != nil {
		return "", nil, false
	}
	raw, err := base64.StdEncoding.DecodeString(body.Protobuf)
	if err != nil {
		return "", nil, false
	}
	return rep.Kind, raw, true
}

// reportedSshd returns the sshd status a frame carries as a signed report (nil for any other frame).
func reportedSshd(env *controlv1.Envelope) *controlv1.SshdStatus {
	kind, raw, ok := reportFrame(env)
	if !ok || kind != "sshd_status" {
		return nil
	}
	var st controlv1.SshdStatus
	if err := proto.Unmarshal(raw, &st); err != nil {
		return nil
	}
	return &st
}
