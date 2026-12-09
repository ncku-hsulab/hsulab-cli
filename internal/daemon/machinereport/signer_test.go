package machinereport

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
)

var fixedNow = func() time.Time { return time.Unix(1_800_000_000, 0) }

func newIdentity(t *testing.T) *keys.Identity {
	t.Helper()
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// collect returns a deliver function that records frames.
func collect(out *[]*controlv1.Envelope) func(*controlv1.Envelope) {
	return func(env *controlv1.Envelope) { *out = append(*out, env) }
}

// verified checks a frame against id and returns its report.
func verified(t *testing.T, id *keys.Identity, env *controlv1.Envelope) policy.MachineReport {
	t.Helper()
	raw := env.GetMachineReport()
	if raw == nil {
		t.Fatalf("frame %T carries no machine report", env.GetBody())
	}
	signed, err := policy.DecodeEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := id.PinnedKey()
	if err != nil {
		t.Fatal(err)
	}
	rep, err := policy.Verifier{}.VerifyMachineReport(signed, pinned)
	if err != nil {
		t.Fatalf("report does not verify: %v", err)
	}
	return rep
}

func TestSendSignsAVerifiableReport(t *testing.T) {
	id := newIdentity(t)
	s, err := Open("", uuid.NewString(), id, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	var frames []*controlv1.Envelope
	if err := s.Send(collect(&frames), "directory_status", &controlv1.DirectoryStatus{Trusted: true, Kid: "k"}); err != nil {
		t.Fatal(err)
	}
	rep := verified(t, id, frames[0])
	if rep.Kind != "directory_status" || rep.Seq != s.Last() || rep.Seq < 1 {
		t.Fatalf("kind %s seq %d last %d", rep.Kind, rep.Seq, s.Last())
	}
}

// Numbers strictly increase across a restart, even when the last numbers before it were never sent.
func TestSequenceContinuesAfterRestart(t *testing.T) {
	id := newIdentity(t)
	machine := uuid.NewString()
	path := filepath.Join(t.TempDir(), "machine-report-seq.json")
	s, err := Open(path, machine, id, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	var frames []*controlv1.Envelope
	for i := 0; i < 3; i++ {
		if err := s.Send(collect(&frames), "command_result", &controlv1.CommandResult{Id: "c"}); err != nil {
			t.Fatal(err)
		}
	}
	before := verified(t, id, frames[2]).Seq

	reopened, err := Open(path, machine, id, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.Send(collect(&frames), "policy_result", &controlv1.PolicyResult{Ok: true}); err != nil {
		t.Fatal(err)
	}
	after := verified(t, id, frames[3])
	if after.Seq <= before || after.Kind != "policy_result" {
		t.Fatalf("after restart seq %d kind %s, want above %d", after.Seq, after.Kind, before)
	}
	// Windows keeps the file under the profile's ACL and reports no Unix mode, so the mode is checked elsewhere only.
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if mode := info.Mode().Perm(); mode&0o077 != 0 {
			t.Fatalf("state file mode %v is not root-only", mode)
		}
	}
}

// A missing state file starts the sequence at the current time, so a lost state never reuses old numbers.
func TestMissingStateStartsAboveTheClock(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "absent.json"), uuid.NewString(), newIdentity(t), fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	if s.Last() != uint64(fixedNow().UnixMilli()) {
		t.Fatalf("start %d, want the clock in milliseconds", s.Last())
	}
}

// An unreadable state file falls back to the clock, and the reservation written afterwards repairs it.
func TestCorruptStateFallsBackToTheClock(t *testing.T) {
	id := newIdentity(t)
	path := filepath.Join(t.TempDir(), "seq.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path, uuid.NewString(), id, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	if s.Last() != uint64(fixedNow().UnixMilli()) {
		t.Fatalf("start %d", s.Last())
	}
	var frames []*controlv1.Envelope
	if err := s.Send(collect(&frames), "command_result", &controlv1.CommandResult{Id: "c"}); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path, uuid.NewString(), id, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Last() < verified(t, id, frames[0]).Seq {
		t.Fatalf("repaired state %d is below the number in use", reopened.Last())
	}
}

func TestNilIdentityIsRefused(t *testing.T) {
	if _, err := Open("", uuid.NewString(), nil, nil); err == nil {
		t.Fatal("a signer without a machine key was accepted")
	}
}
