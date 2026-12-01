package machinecmd

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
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
func (m *memStore) Delete(string) error            { m.creds = nil; return nil }
func (m *memStore) Location() string               { return "memory" }

// deadNetwork is an HTTP transport that never answers until the request is canceled, and counts the calls.
type deadNetwork struct{ calls atomic.Int32 }

func (d *deadNetwork) RoundTrip(r *http.Request) (*http.Response, error) {
	d.calls.Add(1)
	<-r.Context().Done()
	return nil, r.Context().Err()
}

// lockedBuffer is a writer the test can read while the menu writes to it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// With a stored sign-in and a dead network, the guided menu appears within a second: nothing before the first prompt
// waits for the Portal. The person's answer is sent only after the prompt shows, because the prompt discards input
// typed before it (cmdutil.Answer). The network is never touched before the choice.
func TestGuidedMenuDoesNotWaitForPortal(t *testing.T) {
	t.Setenv("HSULAB_CONFIG_DIR", t.TempDir())
	t.Setenv("DISPLAY", ":99") // Linux: a display, so a browser sign-in is possible
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_TTY", "")
	t.Setenv("CI", "")
	dead := &deadNetwork{}
	store := &memStore{creds: &auth.Credentials{Portal: "https://portal.example.test", RefreshToken: "r"}}
	streams, _, _, _ := iostreams.Test()
	streams.SetTTY(true)
	answers, err := answerPipe(streams)
	if err != nil {
		t.Fatal(err)
	}
	errOut := &lockedBuffer{}
	streams.ErrOut = errOut
	f := &cmdutil.Factory{IOStreams: streams, Auth: func() (*auth.Manager, error) {
		return auth.NewManager("https://portal.example.test", store, &http.Client{Transport: dead})
	}}

	type result struct {
		choice guidedChoice
		err    error
	}
	start := time.Now()
	done := make(chan result, 1)
	go func() {
		c, err := chooseGuided(context.Background(), f, addRequest{})
		done <- result{c, err}
	}()
	for !strings.Contains(errOut.String(), "要加入哪台") {
		if time.Since(start) > time.Second {
			t.Fatal("the guided menu did not appear within a second: it waited on the network")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if dead.calls.Load() != 0 {
		t.Fatalf("the menu made %d network calls before the choice", dead.calls.Load())
	}
	if _, err := answers.Write([]byte("\n")); err != nil { // Enter takes the default: this computer
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.err != nil || r.choice != guidedThis {
			t.Fatalf("chooseGuided = %v, %v; want this computer", r.choice, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the menu did not return after the answer")
	}
}

// answerPipe connects the streams' input to a pipe the test writes answers into.
func answerPipe(streams *iostreams.IOStreams) (*io.PipeWriter, error) {
	r, w := io.Pipe()
	streams.In = r
	return w, nil
}
