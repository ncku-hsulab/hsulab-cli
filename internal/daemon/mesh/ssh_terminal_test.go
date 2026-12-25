//go:build connect2

package mesh

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

type terminalPipe struct{ net.Conn }

func (p terminalPipe) CloseWrite() error { return p.Close() }

// The browser's post-hello stream runs over net.Pipe with a real Noise IK
// handshake. Substitute only the policy store and final login decision.
func TestMeshTerminalReceiver(t *testing.T) {
	key := func() noise.Keypair {
		t.Helper()
		k, err := noise.GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	browser, target := key(), key()
	verify := func(proof policy.RequesterProof, static []byte, _ time.Time) (policystore.Requester, policy.TerminalKey, error) {
		if proof.Terminal == nil || proof.Terminal.Payload != "dGVybQ" || !bytes.Equal(static, browser.Public) {
			return policystore.Requester{}, policy.TerminalKey{}, errSSH
		}
		return policystore.Requester{UserID: "user", DeviceKeyID: "terminal", RootKeyID: "root"},
			policy.TerminalKey{UserID: "user", MachineID: "target", Key: policy.PinnedKey{ID: "terminal"}}, nil
	}
	allowed := func(l terminalLogin) bool { return l.account == "alice" && l.grant == "owner" }
	for _, tc := range []string{"accepted", "other user", "other key", "other account", "other grant", "other target", "other static", "device proof", "invalid proof", "non-SSH"} {
		t.Run(tc, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			left, right := net.Pipe()
			defer left.Close()
			req := clientstream.Request{
				Header: clientstream.NewSSHHeader("user", "terminal", "", "owner", "alice"),
				Proof:  policy.RequesterProof{Links: []policy.Envelope{{Payload: "e30"}}, Terminal: &policy.Envelope{Payload: "dGVybQ"}},
				Static: browser, TargetNoise: target.Public,
			}
			machine := "target"
			switch tc {
			case "other user":
				req.Header.Requester.UserId = "other"
			case "other key":
				req.Header.Requester.DeviceKeyId = "other"
			case "other account":
				req.Header.SshAccount = "root"
			case "other grant":
				req.Header.GrantId = "another"
			case "other target":
				machine = "other"
			case "other static":
				req.Static = key()
			case "device proof":
				req.Proof.Terminal = nil
			case "invalid proof":
				req.Proof.Terminal.Payload = "e30"
			case "non-SSH":
				req.Header.Port = 443
			}
			result := make(chan error, 1)
			go func() {
				defer right.Close()
				secure, login, err := acceptTerminal(ctx, terminalPipe{right}, target, machine, verify, allowed)
				if err == nil && !slices.EqualFunc(login.links, req.Proof.Links, func(a, b policy.Envelope) bool { return a.Payload == b.Payload }) {
					err = errors.New("the login lost its chain")
				}
				if err == nil && tc == "accepted" {
					buf := make([]byte, 4)
					if _, err = io.ReadFull(secure, buf); err == nil {
						_, err = secure.Write(buf)
					}
				}
				result <- err
			}()
			conn, err := clientstream.Open(ctx, left, req)
			if tc != "accepted" {
				if err == nil || <-result == nil || ctx.Err() != nil {
					t.Fatal("expected an immediate refusal")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err = conn.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 4)
			if _, err = io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
				t.Fatalf("round trip %q: %v", buf, err)
			}
			if err := <-result; err != nil {
				t.Fatal(err)
			}
		})
	}
}

type terminalFacts struct{ key, chain error }

func (f terminalFacts) TerminalKeyLive(time.Time, policy.TerminalKey) error { return f.key }
func (f terminalFacts) ReplayChain([]policy.Envelope) error                 { return f.chain }

// An open terminal ends when one of its keys is revoked, and when its chain no longer proves them (PROTOCOL.md 12.34).
func TestMeshTerminalLive(t *testing.T) {
	var l terminalLogin
	if !l.live(terminalFacts{}, time.Now()) {
		t.Fatal("a live terminal ended")
	}
	if l.live(terminalFacts{key: errSSH}, time.Now()) || l.live(terminalFacts{chain: errSSH}, time.Now()) {
		t.Fatal("the terminal outlived its keys or its chain")
	}
}
