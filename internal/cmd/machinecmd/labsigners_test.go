package machinecmd

import (
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

func TestLabSigners(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	self := policy.SignerChain{UserID: a.String(), RootKeyID: "sha256:a"}
	list := []struct {
		ChainRootKeyId string    `json:"chainRootKeyId"` //nolint:revive // must match the generated field name
		Name           string    `json:"name"`
		UserId         uuid.UUID `json:"userId"` //nolint:revive // must match the generated field name
	}{{ChainRootKeyId: "sha256:a", Name: "Ann", UserId: a}, {ChainRootKeyId: "sha256:b", Name: "Bo", UserId: b}}
	enr := &connectapi.Enrollment{}
	enr.Signers = &list
	chains, names, err := labSigners(enr, self)
	if err != nil || len(chains) != 2 || chains[1].UserID != b.String() || names[0] != "Ann" {
		t.Fatalf("chains %v names %v err %v", chains, names, err)
	}
	if _, _, err := labSigners(enr, policy.SignerChain{UserID: uuid.NewString(), RootKeyID: "sha256:c"}); clierr.AsError(err).Code != "lab_signer_not_self" {
		t.Fatalf("outsider: %v", err)
	}
	if _, _, err := labSigners(&connectapi.Enrollment{}, self); clierr.AsError(err).Code != "lab_signers_missing" {
		t.Fatalf("missing: %v", err)
	}
}
