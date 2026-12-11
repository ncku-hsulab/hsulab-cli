//go:build darwin || linux

package connectcmd

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

// ownerPortDaemon is a hsulabd whose owner-port listener is supplied by the test.
type ownerPortDaemon struct {
	listen func(ctx context.Context, req localapi.ConnectPortRequest) (net.Listener, error)
}

func (ownerPortDaemon) Status(context.Context) (localapi.Status, error) {
	return localapi.Status{APIVersion: localapi.Version}, nil
}

func (ownerPortDaemon) Identity(context.Context) (localapi.Identity, error) {
	return localapi.Identity{}, nil
}

func (ownerPortDaemon) Genesis(context.Context, localapi.GenesisRequest) (uint64, error) {
	return 0, nil
}

func (ownerPortDaemon) Restart(context.Context) error { return nil }

func (d ownerPortDaemon) ConnectPortListener(ctx context.Context, req localapi.ConnectPortRequest) (net.Listener, error) {
	return d.listen(ctx, req)
}

// useDaemon serves d on a Unix socket for the duration of the test and points the agent at it.
func useDaemon(t *testing.T, d localapi.Backend) {
	t.Helper()
	dir, err := os.MkdirTemp("", "hsc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s.sock")
	ln, err := localapi.ListenUnix(path, localapi.Allowlist{UIDs: []int{os.Getuid()}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = localapi.Serve(ctx, ln, d) }()
	saved := newDaemon
	newDaemon = func() *localapi.Client { return localapi.NewClient(path) }
	t.Cleanup(func() { newDaemon = saved })
}

// The agent asks hsulabd for the owner port and accepts on the socket hsulabd passes back: the port is bound by the
// daemon, and the agent never binds it itself.
func TestOwnerPortListenerIsOpenedByHsulabd(t *testing.T) {
	asked := make(chan localapi.ConnectPortRequest, 1)
	useDaemon(t, ownerPortDaemon{listen: func(ctx context.Context, req localapi.ConnectPortRequest) (net.Listener, error) {
		asked <- req
		var lc net.ListenConfig
		return lc.Listen(ctx, "tcp", "127.0.0.1:0")
	}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ln, err := openPortListener(ctx, portEntry{MachineID: "m1", Machine: "gpu1", Port: 22}, "127.77.0.2")
	if err != nil {
		t.Fatalf("openPortListener: %v", err)
	}
	defer func() { _ = ln.Close() }()
	if got := <-asked; got.MachineID != "m1" || got.Port != 22 {
		t.Fatalf("hsulabd was asked for %+v", got)
	}
	if ln.Addr().(*net.TCPAddr).Port == 0 {
		t.Fatal("the passed listener has no port")
	}
}

// The daemon's refusal keeps its code, and a port another program holds is reported as local_port_in_use.
func TestOwnerPortListenerErrorsKeepTheirCodes(t *testing.T) {
	for name, c := range map[string]struct {
		problem string
		want    string
	}{
		"in use":     {"local_port_in_use", "local_port_in_use"},
		"permission": {"local_port_permission", "local_port_permission"},
		"forbidden":  {"forbidden", "forbidden"},
	} {
		useDaemon(t, ownerPortDaemon{listen: func(context.Context, localapi.ConnectPortRequest) (net.Listener, error) {
			return nil, &localapi.Problem{Code: c.problem, Message: "refused"}
		}})
		ln, err := openPortListener(context.Background(), portEntry{MachineID: "m1", Port: 22}, "127.77.0.2")
		var ce *clierr.Error
		if ln != nil || !errors.As(err, &ce) || ce.Code != c.want {
			t.Errorf("%s: listener %v, err %v, want code %s", name, ln, err, c.want)
		}
	}
}
