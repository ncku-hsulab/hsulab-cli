package connectcmd

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/connectview"
)

// meshConn starts at the address of this computer, the fake Connect's second machine.
type meshConn struct{ net.Conn }

func (meshConn) LocalAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort("10.77.0.2:50000"))
}

func useNetwork(t *testing.T, joined bool) {
	t.Helper()
	previous := computerNetwork
	t.Cleanup(func() { computerNetwork = previous })
	computerNetwork = func() connectview.Network {
		return connectview.Network{
			Computer: func(context.Context) connectview.Computer { return connectview.Computer{Joined: joined} },
			Lookup:   func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("no such host") },
			Dial: func(context.Context, string) (net.Conn, error) {
				here, there := net.Pipe()
				t.Cleanup(func() { _ = there.Close() })
				return meshConn{here}, nil
			},
			OnMesh: func(address string) bool { return address == "10.77.0.2" },
		}
	}
}

func TestServiceListShowsNamesTheMeshAnswers(t *testing.T) {
	useNetwork(t, false)
	env := testEnv(t, &fakeConnect{ssh: true, ports: "all"})
	if err := env.Run(NewCmd, "service", "list"); err != nil {
		t.Fatal(err)
	}
	var list []connectview.Service
	if err := json.Unmarshal(env.Out.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 || list[0].Address != "gpu1.hsulab.internal:8888" || list[0].Open != "http://gpu1.hsulab.internal:8888" || list[1].Type != "ssh" || list[2].Ports != "all" {
		t.Fatalf("list = %+v", list)
	}
	if !strings.Contains(env.ErrOut.String(), "hsulab connect machine add") {
		t.Fatalf("a computer that has not joined must say so: %q", env.ErrOut)
	}
}

func TestOpen(t *testing.T) {
	useNetwork(t, true)
	var links []string
	run := func(c *fakeConnect, args ...string) (*cmdtest.Env, string) {
		links = nil
		env := testEnv(t, c)
		env.Factory.Browser = func(url string) error { links = append(links, url); return nil }
		if err := env.Run(NewCmd, append([]string{"open"}, args...)...); err != nil {
			return env, err.Code + " " + err.Hint
		}
		return env, ""
	}
	web := func() *fakeConnect {
		return &fakeConnect{ports: []any{map[string]any{"proto": "TCP", "from": 8888, "to": 8888}}}
	}
	// The only service opens at once, at the address this computer can use.
	if _, code := run(web(), "gpu1"); code != "" || !slices.Equal(links, []string{"http://10.77.0.1:8888"}) {
		t.Fatalf("web: %s %q", code, links)
	}
	all := func() *fakeConnect { return &fakeConnect{ssh: true, ports: "all"} }
	if _, code := run(all(), "gpu1"); !strings.HasPrefix(code, "service_ambiguous") || !strings.Contains(code, "jupyter, ssh") || links != nil {
		t.Fatalf("several: %s", code)
	}
	if _, code := run(all(), "gpu1", "jupyter.x"); !strings.HasPrefix(code, "service_not_found") {
		t.Fatalf("unknown: %s", code)
	}
	if env, code := run(all(), "gpu1", "postgres"); code != "" || links != nil || !strings.Contains(env.Out.String(), `"address": "10.77.0.1:5432"`) {
		t.Fatalf("unlisted type through an all-ports share: %s %s", code, env.Out)
	}
	if env, code := run(all(), "gpu1", "ssh"); code != "" || !strings.Contains(env.Out.String(), `"opened": false`) || !strings.Contains(env.Out.String(), "ssh gpu1.hsulab.internal") {
		t.Fatalf("ssh without a terminal prints the command: %s %s", code, env.Out)
	}
	if _, code := run(web(), "gpu1", "smb"); !strings.HasPrefix(code, "service_not_found") {
		t.Fatalf("smb that is not shared: %s", code)
	}
	previous := openFolder
	t.Cleanup(func() { openFolder = previous })
	openFolder = func(context.Context, *cmdutil.Factory, string) ([]string, error) {
		return []string{"/Volumes/home"}, nil
	}
	if _, code := run(all(), "gpu1", "smb"); code != "" || !slices.Equal(links, []string{"/Volumes/home"}) {
		t.Fatalf("smb: %s %q", code, links)
	}
	useNetwork(t, false)
	if _, code := run(all(), "gpu1", "ssh"); !strings.HasPrefix(code, "not_joined") {
		t.Fatalf("not joined: %s", code)
	}
}
