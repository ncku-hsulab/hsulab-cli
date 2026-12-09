package core

import (
	"testing"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/inventory"
)

// The inventory report is the plain Inventory frame, unchanged.
func TestInventoryReportIsPlainFrame(t *testing.T) {
	d := New(Deps{})
	want := inventoryMessage(inventory.Inventory{
		Hash: "abc", CPUModel: "Xeon", CPUCores: 8,
		GPUs: []inventory.GPU{{Name: "H100", MemoryTotal: 80 << 30}},
	})
	var sent []*controlv1.Envelope
	d.sendReport(func(env *controlv1.Envelope) { sent = append(sent, env) }, want)
	if len(sent) != 1 || !proto.Equal(sent[0].GetInventory(), want) {
		t.Fatalf("sent %v", sent)
	}
}

// Every report kind travels in its own control frame.
func TestEveryReportKindHasItsFrame(t *testing.T) {
	for _, msg := range []proto.Message{
		&controlv1.Hello{}, &controlv1.Inventory{}, &controlv1.Metrics{}, &controlv1.RouteState{}, &controlv1.CommandResult{},
		&controlv1.PolicyResult{}, &controlv1.LocalAccounts{}, &controlv1.AccountRemovalResult{}, &controlv1.AccountCreateResult{},
		&controlv1.DirectoryStatus{}, &controlv1.SshdStatus{},
	} {
		if reportEnvelope(msg) == nil {
			t.Errorf("%T has no report frame", msg)
		}
	}
	if reportEnvelope(&controlv1.Ping{}) != nil {
		t.Error("a Ping became a report")
	}
}

// Metrics samples never block: a full queue drops them.
func TestMetricsNeverBlock(t *testing.T) {
	d := New(Deps{})
	out := make(chan *controlv1.Envelope, 1)
	d.sendMetrics(out, &controlv1.Metrics{CpuPercent: 12})
	d.sendMetrics(out, &controlv1.Metrics{CpuPercent: 13}) // queue full: dropped, not blocked
	if env := <-out; env.GetMetrics().GetCpuPercent() != 12 {
		t.Fatalf("got %v", env)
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
