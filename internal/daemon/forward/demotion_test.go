package forward

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// adminOnlyGate allows an SSH tunnel only to an administrator, as the admin pseudo-grant does.
type adminOnlyGate struct{}

func (adminOnlyGate) Allow(_ time.Time, req policystore.Requester, _, _ string) error {
	if req.Admin {
		return nil
	}
	return errors.New("not_admin")
}

func (adminOnlyGate) Port() int { return SSHPort }

// passkeyDir is a fresh directory: the owner holds the given Passkey, and is an administrator while admin is set.
type passkeyDir struct {
	admin   bool
	passkey string
}

func (d passkeyDir) Member(string) ([]string, bool) { return nil, true }

func (d passkeyDir) IsAdmin(_ string, root string) bool { return d.admin && root == d.passkey }

func (passkeyDir) AdminChains() ([]policy.SignerChain, time.Time, bool) {
	return nil, time.Time{}, false
}
func (passkeyDir) ChainRootCurrent(string, string) bool  { return true }
func (passkeyDir) ChainRootReplaced(string, string) bool { return false }
func (passkeyDir) UserDisabled(string) bool              { return false }
func (passkeyDir) FreshUntil() (time.Time, bool)         { return time.Now().Add(time.Hour), true }
func (passkeyDir) Username(string) (string, bool)        { return "", false }

func (d passkeyDir) PasskeyBound(_ string, root string) bool { return root == d.passkey }

func (d passkeyDir) PasskeyKeyIDs(string) ([]string, bool) { return []string{d.passkey}, true }

// An administrator demoted in Portal loses an SSH tunnel that is already open: the next Recheck re-derives the
// requester from its proven identity, finds no admin status and closes the stream (PROTOCOL.md 12.7).
func TestSSHTunnelCutWhenAdminDemoted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, sshGrant)
	w.targetStore.SetDirectory(passkeyDir{admin: true, passkey: w.owner.pin.ID})
	clientMgr, targetMgr := sshWorld(t, ctx, w, adminOnlyGate{}, nil)
	if err := clientMgr.SetAccess(ctx, []Machine{{ID: fxMachineID, Name: "gpu1", NoiseKey: w.target.Public, GrantID: fxGrantID}}); err != nil {
		t.Fatal(err)
	}
	conn, err := clientMgr.ConnectSSH(ctx, "gpu1", "alice")
	if err != nil {
		t.Fatalf("administrator refused before demotion: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	_ = setDeadline(conn, time.Now().Add(5*time.Second))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}

	w.targetStore.SetDirectory(passkeyDir{admin: false, passkey: w.owner.pin.ID})
	targetMgr.Recheck()
	// The noise connection does not honor read deadlines here, so the read runs under its own timer.
	read := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 1))
		read <- err
	}()
	select {
	case err := <-read:
		if err == nil {
			t.Fatal("tunnel of a demoted administrator returned data")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("tunnel of a demoted administrator is still open")
	}
}

func (adminOnlyGate) Accounts(time.Time, policystore.Requester, string) []string { return nil }
