package route

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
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
	saved := []any{localMachineID, publishService, unpublishService, waitLocalPolicy, connectLiveRetry, connectLiveWait}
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
	connectLiveRetry = 5 * time.Millisecond
	t.Cleanup(func() {
		localMachineID = saved[0].(func(context.Context) (string, bool))
		publishService = saved[1].(func(context.Context, *cmdutil.Factory, string, int) (connectService, error))
		unpublishService = saved[2].(func(context.Context, *cmdutil.Factory, connectService, string) error)
		waitLocalPolicy = saved[3].(func(context.Context, uint64, time.Duration) bool)
		connectLiveRetry = saved[4].(time.Duration)
		connectLiveWait = saved[5].(time.Duration)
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
	// The route waits for the machine for a few status reads, then goes live.
	portal := &fakePortal{network: "192.0.2.0/24", probeOK: false, taken: map[string]bool{}, waiting: 3}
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
	if creates != 1 || portal.waiting != 0 {
		t.Fatalf("the route is created once and followed until it is live (creates=%d, waiting=%d)", creates, portal.waiting)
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
	if !strings.Contains(stderr, "through Connect") || strings.Count(stderr, "Waiting for the machine") != 1 || !strings.Contains(stderr, "Removed public service") {
		t.Fatalf("stderr:\n%s", stderr)
	}
	if !strings.Contains(env.Out.String(), `"hostnameGenerated": false`) {
		t.Fatalf("--subdomain chooses the hostname: %s", env.Out)
	}
	if !strings.Contains(env.Out.String(), `"via": "connect"`) {
		t.Fatalf("output must say via connect: %s", env.Out)
	}
	if !strings.Contains(env.Out.String(), `"version": 6`) || !strings.Contains(env.Out.String(), `"status": "live"`) {
		t.Fatalf("applied in the version that serves the live route: %s", env.Out)
	}
}

// --via direct keeps the old behavior on an enrolled machine.
func TestExposeViaDirectOnEnrolledMachine(t *testing.T) {
	m := &fakeMachine{enrolled: true}
	m.install(t)
	portal := &fakePortal{network: "192.0.2.0/24", taken: map[string]bool{}}
	env := cmdtest.New(t, portal, nil)
	err := env.Run(newExposeCmd, "8080", "--via", "direct")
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
	if err := env.Run(newExposeCmd, "8080", "--via", "connect"); err == nil || err.Code != "not_enrolled" || err.Exit != clierr.ExitInvalid {
		t.Fatalf("want not_enrolled, got %v", err)
	}
	m.enrolled = true
	for _, args := range [][]string{
		{"8080", "--via", "connect", "--host", "10.1.2.3"},
		{"8443", "--via", "connect", "--protocol", "https"},
		{"8080", "--via", "tunnel"},
	} {
		if err := env.Run(newExposeCmd, args...); err == nil || err.Exit != clierr.ExitUsage {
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
	if err := env.Run(newExposeCmd, strconv.Itoa(port), "--subdomain", "taken"); err == nil || err.Code != "hostname_exists" {
		t.Fatalf("want hostname_exists, got %v", err)
	}
	if _, unpublished := m.state(); len(unpublished) != 1 {
		t.Fatalf("the service must be taken back: %v", unpublished)
	}
}

// A temporary route whose machine never confirms the service keeps its lease while it waits, then is taken
// back with the service, and the command says why.
func TestExposeConnectMachineNeverConfirms(t *testing.T) {
	fastLease(t)
	m := &fakeMachine{enrolled: true}
	m.install(t)
	connectLiveWait = 150 * time.Millisecond
	port := loopbackListener(t)
	portal := &fakePortal{network: "192.0.2.0/24", taken: map[string]bool{}, waiting: 1 << 30}
	env := cmdtest.New(t, portal, nil)
	err := env.Run(newExposeCmd, strconv.Itoa(port), "--subdomain", "never")
	if err == nil || err.Code != "machine_not_confirmed" || err.Hint == "" {
		t.Fatalf("want machine_not_confirmed with a hint, got %v", err)
	}
	_, creates, heartbeats, deleted := portal.state()
	if creates != 1 || !deleted {
		t.Fatalf("created once and taken back: creates=%d deleted=%v", creates, deleted)
	}
	if heartbeats == 0 {
		t.Fatal("a temporary route's lease is kept alive while it waits")
	}
	if _, unpublished := m.state(); len(unpublished) != 1 {
		t.Fatalf("the service must be taken back: %v", unpublished)
	}
}

// A machine that turns out to belong to someone else never serves the route: stop at once.
func TestExposeConnectOwnerMismatch(t *testing.T) {
	fastLease(t)
	m := &fakeMachine{enrolled: true}
	m.install(t)
	port := loopbackListener(t)
	portal := &fakePortal{network: "192.0.2.0/24", taken: map[string]bool{}, ownerMismatch: true}
	env := cmdtest.New(t, portal, nil)
	err := env.Run(newExposeCmd, strconv.Itoa(port), "--subdomain", "theirs")
	if err == nil || err.Code != "machine_owner_required" {
		t.Fatalf("want machine_owner_required, got %v", err)
	}
	if _, _, _, deleted := portal.state(); !deleted {
		t.Fatal("the route that can never go live is taken back")
	}
}

// A route still waiting for its machine is not reported as applied.
func TestAppliedWaitsForTheMachine(t *testing.T) {
	version := 9
	waiting := &routeChanged{Receipt: &portal.RouteChangeReceipt{ConfigVersion: &version}}
	waiting.Status = portal.AppRouteStatusWaitingMachine
	if o := applied(waiting); o.Done || o.Reason == "" {
		t.Fatalf("waiting: %+v", o)
	}
	waiting.Status = portal.AppRouteStatusLive
	if o := applied(waiting); !o.Done || o.Version != 9 {
		t.Fatalf("live: %+v", o)
	}
}
