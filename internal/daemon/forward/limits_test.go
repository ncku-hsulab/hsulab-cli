package forward

import (
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// A refusal message is logged refusalLogBurst times per window; the first line of the next window says how many
// were dropped.
func TestRefusalLogLimiter(t *testing.T) {
	var l logLimiter
	now := time.Now()
	for i := range refusalLogBurst {
		if ok, _ := l.allow("m", now); !ok {
			t.Fatalf("line %d dropped inside the burst", i)
		}
	}
	for range 5 {
		if ok, _ := l.allow("m", now); ok {
			t.Fatal("a line over the burst was logged")
		}
	}
	if ok, _ := l.allow("other", now); !ok {
		t.Fatal("another message shares the budget")
	}
	ok, dropped := l.allow("m", now.Add(refusalLogWindow))
	if !ok || dropped != 5 {
		t.Fatalf("next window: ok=%v dropped=%d", ok, dropped)
	}
}

// The daemon's own identity is a MACHINE link or the enrollment approval that embeds it; a person's device is not.
func TestSelfIsMachine(t *testing.T) {
	env := func(doc any) policy.Envelope {
		t.Helper()
		raw, err := jcs.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return policy.Envelope{Payload: policy.EncodeBase64URL(raw)}
	}
	device := Self{Proof: []policy.Envelope{env(policy.DeviceLink{Type: policy.TypeDeviceLink})}}
	machine := Self{Proof: []policy.Envelope{env(policy.DeviceLink{Type: policy.TypeDeviceLink, Kind: policy.KindMachine})}}
	approval := Self{Proof: []policy.Envelope{env(map[string]string{"type": policy.TypeEnrollmentApproval})}}
	if device.IsMachine() || !machine.IsMachine() || !approval.IsMachine() || (Self{}).IsMachine() {
		t.Fatalf("device=%v machine=%v approval=%v", device.IsMachine(), machine.IsMachine(), approval.IsMachine())
	}
}
