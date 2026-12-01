package machinecmd

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/auth"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// memStore is a credential store that holds one sign-in.
type memStore struct{ creds *auth.Credentials }

func (m *memStore) Load(string) (*auth.Credentials, error) {
	if m.creds == nil {
		return nil, auth.ErrNoCredentials
	}
	return m.creds, nil
}
func (m *memStore) Save(c *auth.Credentials) error { m.creds = c; return nil }
func (m *memStore) Delete(string) error             { m.creds = nil; return nil }
func (m *memStore) Location() string                { return "memory" }

// deadNetwork is an HTTP transport that never answers until the request is cancelled, and counts the calls.
type deadNetwork struct{ calls atomic.Int32 }

func (d *deadNetwork) RoundTrip(r *http.Request) (*http.Response, error) {
	d.calls.Add(1)
	<-r.Context().Done()
	return nil, r.Context().Err()
}

// With a stored sign-in and a dead network, the guided menu still appears at once: nothing before the first prompt
// waits for the Portal. The network check happens only after the person chooses.
func TestGuidedMenuDoesNotWaitForPortal(t *testing.T) {
	t.Setenv("HSULAB_CONFIG_DIR", t.TempDir())
	t.Setenv("DISPLAY", ":99")
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_TTY", "")
	t.Setenv("CI", "")
	dead := &deadNetwork{}
	store := &memStore{creds: &auth.Credentials{Portal: "https://portal.example.test", RefreshToken: "r"}}
	streams, in, _, errOut := iostreams.Test()
	streams.SetTTY(true)
	in.WriteString("\n") // Enter takes the default: this computer
	f := &cmdutil.Factory{IOStreams: streams, Auth: func() (*auth.Manager, error) {
		return auth.NewManager("https://portal.example.test", store, &http.Client{Transport: dead})
	}}

	type result struct {
		choice guidedChoice
		err    error
	}
	done := make(chan result, 1)
	go func() {
		c, err := chooseGuided(context.Background(), f, addRequest{})
		done <- result{c, err}
	}()
	select {
	case r := <-done:
		if r.err != nil || r.choice != guidedThis {
			t.Fatalf("chooseGuided = %v, %v; want this computer", r.choice, r.err)
		}
	case <-time.After(time.Second):
		t.Fatal("the guided menu waited on the network before its first prompt")
	}
	if errOut.Len() == 0 {
		t.Fatal("the menu printed nothing")
	}
	if dead.calls.Load() != 0 {
		t.Fatalf("the menu made %d network calls before the choice", dead.calls.Load())
	}
}
