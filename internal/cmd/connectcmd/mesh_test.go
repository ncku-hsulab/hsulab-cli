//go:build connect2

package connectcmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

func TestMeshDialCLI(t *testing.T) {
	streams, _, out, _ := iostreams.Test()
	f := &cmdutil.Factory{IOStreams: streams}
	if cmd, _, err := NewCmd(f).Find([]string{"dial"}); err != nil || cmd.Name() != "dial" {
		t.Fatal("missing dial command")
	}
	for _, port := range []string{"", "0", "65536", "-1", "+80", "08", " 80", "1.2"} {
		err := meshDial(t.Context(), f, "", "gpu1", port)
		var ce *clierr.Error
		if !errors.As(err, &ce) || ce.Code != "usage" {
			t.Errorf("%q did not fail input validation", port)
		}
	}
	client, server := net.Pipe()
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	data := []byte{1, 0, 13, 10, 255}
	go func() { defer server.Close(); _, _ = io.CopyN(server, server, int64(len(data))) }()
	if err := meshStdio(ctx, client, client, bytes.NewReader(data), out); err != nil || !bytes.Equal(out.Bytes(), data) {
		t.Fatalf("raw stream corruption: %v", err)
	}
}

func TestNetworkSnapshot(t *testing.T) {
	env := testEnv(t, &fakeConnect{ssh: true, ports: "all"})
	if err := env.Run(NewCmd, "network"); err != nil {
		t.Fatal(err)
	}
	var view struct {
		Grants []struct {
			Selector, To string
			SSH          bool
		}
		Nodes, Selectors []any
	}
	if err := json.Unmarshal(env.Out.Bytes(), &view); err != nil || len(view.Grants) != 1 || len(view.Nodes) != 2 || len(view.Selectors) != 1 || view.Grants[0].To != gpu1ID || view.Grants[0].Selector != "mine" || !view.Grants[0].SSH {
		t.Fatal(err, env.Out)
	}
}
