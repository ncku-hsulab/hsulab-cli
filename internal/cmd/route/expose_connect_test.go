package route

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
)

const testMachine = "3f1c2d3e-4b5a-4c6d-8e7f-9a0b1c2d3e4f"

// fakeMachine stands in for this computer's hsulabd and the machine-policy signing.
type fakeMachine struct {
	mu          sync.Mutex
	enrolled    bool
	published   []int
	unpublished []string
}

func (m *fakeMachine) install(t *testing.T) {
	t.Helper()
	saved := []any{localMachineID, publishService, unpublishService, waitLocalPolicy, connectAttachRetry}
	localMachineID = func(context.Context) (string, bool) { return testMachine, m.enrolled }
	publishService = func(_ context.Context, _ *cmdutil.Factory, machineID string, port int) (connectService, error) {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.published = append(m.published, port)
		return connectService{MachineID: machineID, MachineName: "e2e-1", Service: "expose-" + strconv.Itoa(port), Port: port, Version: 2, Created: true}, nil
	}
	unpublishService = func(_ context.Context, _ *cmdutil.Factory, p connectService, host string) error {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.unpublished = append(m.unpublished, p.Service+"@"+host)
		return nil
	}
	waitLocalPolicy = func(context.Context, uint64, time.Duration) bool { return true }
	connectAttachRetry = 5 * time.Millisecond
	t.Cleanup(func() {
		localMachineID = saved[0].(func(context.Context) (string, bool))
		publishService = saved[1].(func(context.Context, *cmdutil.Factory, string, int) (connectService, error))
		unpublishService = saved[2].(func(context.Context, *cmdutil.Factory, connectService, string) error)
		waitLocalPolicy = saved[3].(func(context.Context, uint64, time.Duration) bool)
		connectAttachRetry = saved[4].(time.Duration)
	})
}

func (m *fakeMachine) state() ([]int, []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]int(nil), m.published...), append([]string(nil), m.unpublished...)
}

// loopbackListener listens on 127.0.0.1 only: a direct exposure could not reach it, Connect can.
func loopbackListener(t *testing.T) int {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	accept(l)
	return l.Addr().(*net.TCPAddr).Port
}

// On an enrolled machine, expose goes through Connect by default: it signs the port as a public
// service, targets the route at it (no upstream, no gateway probe, no approved network needed) and
// takes the service back on Ctrl-C.
func TestExposeOnEnrolledMachineUsesConnect(t *testing.T) {
	fastLease(t)
	m := &fakeMachine{enrolled: true}
	m.install(t)
	port := loopbackListener(t)
	// No approved network contains this computer, and the gateway probe would fail: neither matters.
	portal := &fakePortal{network: "192.0.2.0/24", probeOK: false, taken: map[string]bool{}, notPublic: 2}
	env := cmdtest.New(t, portal, nil)
	run := start(env, strconv.Itoa(port), "--subdomain", "e2e-connect", "--yes")
	eventually(t, "a heartbeat", func() bool { _, _, beats, _ := portal.state(); return beats > 0 })
	run.cancel()
	if err := run.wait(t); err != nil {
		t.Fatalf("expose failed: %v\n%s", err, run.stderr)
	}
	created, creates, _, deleted := portal.state()
	machine, _ := created["machine"].(map[string]any)
	if machine["machineId"] != testMachine || machine["service"] != "expose-"+strconv.Itoa(port) || machine["mode"] != "AUTO" {
		t.Fatalf("route must target the machine service: %v", created)
	}
	if created["upstream"] != nil {
		t.Fatalf("a Connect route has no upstream: %v", created["upstream"])
	}
	if creates != 1 || portal.notPublic != 0 {
		t.Fatalf("service_not_public must be retried until the Portal learns the service (creates=%d)", creates)
	}
	if !deleted {
		t.Fatal("Ctrl-C must delete the route")
	}
	published, unpublished := m.state()
	if len(published) != 1 || published[0] != port {
		t.Fatalf("published %v", published)
	}
	if len(unpublished) != 1 || unpublished[0] != "expose-"+strconv.Itoa(port)+"@e2e-connect.int.hsulab.net" {
		t.Fatalf("the service must be taken back after the route: %v", unpublished)
	}
	stderr := run.stderr.String()
	if !strings.Contains(stderr, "through Connect") || !strings.Contains(stderr, "Waiting for the Portal") || !strings.Contains(stderr, "Removed public service") {
		t.Fatalf("stderr:\n%s", stderr)
	}
	if !strings.Contains(env.Out.String(), `"hostnameGenerated": false`) {
		t.Fatalf("--subdomain chooses the hostname: %s", env.Out)
	}
	if !strings.Contains(env.Out.String(), `"via": "connect"`) {
		t.Fatalf("output must say via connect: %s", env.Out)
	}
}

// --via direct keeps the old behavior on an enrolled machine.
func TestExposeViaDirectOnEnrolledMachine(t *testing.T) {
	m := &fakeMachine{enrolled: true}
	m.install(t)
	portal := &fakePortal{network: "192.0.2.0/24", taken: map[string]bool{}}
	env := cmdtest.New(t, portal, nil)
	err := env.Run(NewExposeCmd, "8080", "--via", "direct")
	if err == nil || err.Code != "not_reachable_network" {
		t.Fatalf("want the direct path's network check, got %v", err)
	}
	if published, _ := m.state(); len(published) != 0 {
		t.Fatal("--via direct must not sign anything")
	}
}

func TestExposeViaConnectNeedsAnEnrolledMachine(t *testing.T) {
	m := &fakeMachine{enrolled: false}
	m.install(t)
	env := cmdtest.New(t, &fakePortal{network: "10.0.0.0/8", taken: map[string]bool{}}, nil)
	if err := env.Run(NewExposeCmd, "8080", "--via", "connect"); err == nil || err.Code != "not_enrolled" || err.Exit != clierr.ExitInvalid {
		t.Fatalf("want not_enrolled, got %v", err)
	}
	m.enrolled = true
	for _, args := range [][]string{
		{"8080", "--via", "connect", "--host", "10.1.2.3"},
		{"8443", "--via", "connect", "--protocol", "https"},
		{"8080", "--via", "tunnel"},
	} {
		if err := env.Run(NewExposeCmd, args...); err == nil || err.Exit != clierr.ExitUsage {
			t.Errorf("%v: want a usage error, got %v", args, err)
		}
	}
}

// A failed create takes the signed service back, so nothing stays public.
func TestExposeConnectCreateFailureUnpublishes(t *testing.T) {
	m := &fakeMachine{enrolled: true}
	m.install(t)
	port := loopbackListener(t)
	portal := &fakePortal{network: "192.0.2.0/24", taken: map[string]bool{"taken": true}}
	env := cmdtest.New(t, portal, nil)
	if err := env.Run(NewExposeCmd, strconv.Itoa(port), "--subdomain", "taken"); err == nil || err.Code != "hostname_exists" {
		t.Fatalf("want hostname_exists, got %v", err)
	}
	if _, unpublished := m.state(); len(unpublished) != 1 {
		t.Fatalf("the service must be taken back: %v", unpublished)
	}
}
