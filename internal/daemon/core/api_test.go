package core

import (
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// A reset-lock may only move the machine to a chain of its own owner.
func TestCheckResetOwner(t *testing.T) {
	const owner = "11111111-1111-4111-8111-111111111111"
	chain := func(user string) policy.SignerChain {
		return policy.SignerChain{UserID: user, RootKeyID: "sha256:root"}
	}

	if p := checkResetOwner(owner, []policy.SignerChain{chain(owner)}); p != nil {
		t.Fatalf("owner's own chain refused: %+v", p)
	}
	if p := checkResetOwner(owner, []policy.SignerChain{chain(owner), chain("22222222-2222-4222-8222-222222222222")}); p == nil {
		t.Fatal("a signer of another user was accepted into the owner's machine")
	}
	if p := checkResetOwner(owner, []policy.SignerChain{chain("22222222-2222-4222-8222-222222222222")}); p == nil || p.Code != "signer_not_owner" {
		t.Fatalf("another user's chain accepted: %+v", p)
	}
	if p := checkResetOwner("", []policy.SignerChain{chain(owner)}); p == nil || p.Code != "owner_unknown" {
		t.Fatalf("reset accepted before an owner is known: %+v", p)
	}
}
