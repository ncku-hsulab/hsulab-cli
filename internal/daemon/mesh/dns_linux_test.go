//go:build connect2 && linux

package mesh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

const testLinkPath = dbus.ObjectPath("/org/freedesktop/resolve1/link/_37")

// fakeResolved records method calls and answers property reads like systemd-resolved.
type fakeResolved struct {
	calls   []string // changes only, in order
	fail    map[string]error
	links   []resolvedLinkDomain
	foreign []resolvedDomain // one DNS delegate, when set
	scopes  uint64
	opened  int
	closed  int
	ready   chan struct{} // closed when the domain is set
}

func newFakeResolved() *fakeResolved {
	return &fakeResolved{fail: map[string]error{}, scopes: resolvedDNSScope, ready: make(chan struct{})}
}

func (f *fakeResolved) Close() error { f.closed++; return nil }

func (f *fakeResolved) Call(_ context.Context, path dbus.ObjectPath, method string, args ...any) ([]any, error) {
	name := method[strings.LastIndex(method, ".")+1:]
	if err := f.fail[name]; err != nil {
		return nil, err
	}
	switch name {
	case "Get":
		values := map[string]any{
			"/org/freedesktop/resolve1 Domains":    f.links,
			"/delegate Domains":                    f.foreign,
			string(testLinkPath) + " DNSEx":        []resolvedServer{{2, []byte{127, 78, 0, 53}, 51234, ""}},
			string(testLinkPath) + " Domains":      []resolvedDomain{{"hsulab.internal", true}},
			string(testLinkPath) + " DefaultRoute": false,
			string(testLinkPath) + " ScopesMask":   f.scopes,
		}
		v, ok := values[string(path)+" "+args[1].(string)]
		if !ok {
			return nil, fmt.Errorf("unexpected property %s %v", path, args)
		}
		return []any{dbus.MakeVariant(v)}, nil
	case "GetLink":
		return []any{testLinkPath}, nil
	case "ListDelegates":
		if f.foreign == nil {
			return nil, dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownMethod"}
		}
		return []any{[]resolvedDelegateRow{{"office", "/delegate"}}}, nil
	}
	f.calls = append(f.calls, fmt.Sprint(name, " ", dbus.SignatureOf(args...), " ", args))
	if name == "SetLinkDomains" {
		close(f.ready)
	}
	return nil, nil
}

func (f *fakeResolved) dns(t *testing.T) linuxDNS {
	t.Helper()
	conf := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(conf, []byte("nameserver 127.0.0.53\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return linuxDNS{
		open:  func(context.Context) (resolvedBus, error) { f.opened++; return f, nil },
		index: func(string) (int32, error) { return 7, nil },
		ip: func(_ context.Context, args ...string) ([]byte, error) {
			f.calls = append(f.calls, "ip "+strings.Join(args, " "))
			return nil, nil
		},
		resolvConf: conf,
	}
}

var resolvedSetup = []string{
	"ip -4 address add 127.78.0.53/32 dev hsulab0 scope host noprefixroute",
	"SetLinkDefaultRoute ib [7 false]",
	"SetLinkDNSOverTLS is [7 no]",
	"SetLinkDNSSEC is [7 no]",
	"SetLinkDNSEx ia(iayqs) [7 [{2 [127 78 0 53] 51234 }]]",
	"SetLinkDomains ia(sb) [7 [{hsulab.internal true}]]",
}

const resolvedAddressGone = "ip -4 address del 127.78.0.53/32 dev hsulab0"

func TestMeshDNSLinuxCallsAndCancel(t *testing.T) {
	f := newFakeResolved()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- f.dns(t).publish(ctx, "hsulab0", 51234) }()
	select {
	case <-f.ready:
	case err := <-done:
		t.Fatal(err)
	}
	select {
	case err := <-done:
		t.Fatalf("registration ended before cancellation: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if want := append(slices.Clone(resolvedSetup), "RevertLink i [7]", resolvedAddressGone); !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("calls:\n%s", strings.Join(f.calls, "\n"))
	}
	if f.opened != f.closed {
		t.Fatal("bus connection left open")
	}
}

// The interface disappears together with its settings. A later interface with the same name is not ours.
func TestMeshDNSLinuxRevertOnlyOwnLink(t *testing.T) {
	for name, index := range map[string]func(string) (int32, error){
		"gone":     func(string) (int32, error) { return 0, errors.New("no such interface") },
		"replaced": func(string) (int32, error) { return 8, nil },
	} {
		f := newFakeResolved()
		d := f.dns(t)
		d.index = index
		d.revert(t.Context(), "hsulab0", 7)
		if len(f.calls) != 0 || f.opened != 0 {
			t.Fatalf("%s: touched a foreign link: %v", name, f.calls)
		}
	}
}

func TestMeshDNSLinuxForeign(t *testing.T) {
	for name, change := range map[string]func(*fakeResolved){
		"other link":  func(f *fakeResolved) { f.links = []resolvedLinkDomain{{3, "hsulab.internal", true}} },
		"global":      func(f *fakeResolved) { f.links = []resolvedLinkDomain{{0, "HSULAB.internal.", false}} },
		"own link":    func(f *fakeResolved) { f.links = []resolvedLinkDomain{{7, "hsulab.internal", true}} },
		"delegate":    func(f *fakeResolved) { f.foreign = []resolvedDomain{{"hsulab.internal", true}} },
		"unreadable":  func(f *fakeResolved) { f.fail["Get"] = errors.New("denied") },
		"no delegate": func(f *fakeResolved) { f.fail["ListDelegates"] = errors.New("denied") },
	} {
		f := newFakeResolved()
		change(f)
		if err := f.dns(t).publish(t.Context(), "hsulab0", 51234); err == nil || len(f.calls) != 0 {
			t.Fatalf("%s: err=%v calls=%v", name, err, f.calls)
		}
	}
	// Unrelated domains, a parent zone and unrelated delegates stay as they are and do not block.
	f := newFakeResolved()
	f.links = []resolvedLinkDomain{{2, "corp.example", false}, {3, "internal", true}, {3, ".", true}}
	f.foreign = []resolvedDomain{{"corp.example", true}}
	if changed, err := f.dns(t).register(t.Context(), 7, 51234); err != nil || !changed {
		t.Fatal(changed, err)
	}
}

func TestMeshDNSLinuxFailures(t *testing.T) {
	unknown := dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownMethod"}
	busy := dbus.Error{Name: "org.freedesktop.resolve1.LinkBusy"}
	for _, tc := range []struct {
		method string
		err    error
		want   string
	}{
		{"SetLinkDefaultRoute", unknown, "systemd 246"},
		{"SetLinkDNSEx", unknown, "systemd 246"},
		{"SetLinkDefaultRoute", busy, "systemd-networkd"},
		{"SetLinkDomains", errors.New("denied"), "SetLinkDomains"},
	} {
		f := newFakeResolved()
		f.fail[tc.method] = tc.err
		err := f.dns(t).publish(t.Context(), "hsulab0", 51234)
		if err == nil || !strings.Contains(err.Error(), tc.want) || !slices.Contains(f.calls, "RevertLink i [7]") || f.calls[len(f.calls)-1] != resolvedAddressGone {
			t.Fatalf("%s: err=%v calls=%v", tc.method, err, f.calls)
		}
	}
	// Settings that resolved accepted but does not use are taken back.
	f := newFakeResolved()
	f.scopes = 0
	if err := f.dns(t).publish(t.Context(), "hsulab0", 51234); err == nil || !slices.Contains(f.calls, "RevertLink i [7]") {
		t.Fatalf("err=%v calls=%v", err, f.calls)
	}
	for _, iface := range []string{"", "eth0", "hsulab1"} {
		if err := newFakeResolved().dns(t).publish(t.Context(), iface, 51234); err == nil {
			t.Fatal("accepted foreign interface")
		}
	}
}

// Without systemd-resolved the call fails and nothing is touched.
func TestMeshDNSLinuxMissing(t *testing.T) {
	f := newFakeResolved()
	d := f.dns(t)
	d.open = func(context.Context) (resolvedBus, error) { return nil, errors.New("not running") }
	if err := d.publish(t.Context(), "hsulab0", 51234); err == nil || len(f.calls) != 0 {
		t.Fatal(err, f.calls)
	}
}

func TestMeshDNSLinuxStubDetection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	if usesResolvedStub(path) {
		t.Fatal("missing file")
	}
	for text, want := range map[string]bool{
		"nameserver 127.0.0.53\noptions edns0\n":          true,
		"# nameserver 127.0.0.53\nnameserver 192.0.2.1\n": false,
	} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if usesResolvedStub(path) != want {
			t.Fatal(text)
		}
	}
}

// TestMeshDNSLinuxResolved runs only on a disposable host with systemd-resolved, as root. It opens hsulab0 with
// a reserved address and serves one name until HSULAB_TEST_RESOLVED (a duration) is over.
func TestMeshDNSLinuxResolved(t *testing.T) {
	limit, err := time.ParseDuration(os.Getenv("HSULAB_TEST_RESOLVED"))
	if err != nil || os.Geteuid() != 0 {
		t.Skip("set HSULAB_TEST_RESOLVED to a duration on a disposable root host")
	}
	nic, err := newLinuxTUN()
	if err != nil {
		t.Fatal(err)
	}
	defer nic.Close()
	run, err := linuxIPCommand()
	if err != nil {
		t.Fatal(err)
	}
	d := &linuxTUN{Device: nic, run: run, peers: platformRoutes{}}
	for _, args := range [][]string{{"address", "add", "10.77.254.250/32", "dev", linuxTunnelName}, {"link", "set", "dev", linuxTunnelName, "up"}} {
		if _, err := d.run(t.Context(), args...); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- LinuxDNS(ctx, linuxTunnelName, func(label string) netip.Addr {
			if label == "gpu1" {
				return netip.MustParseAddr("10.77.254.251")
			}
			return netip.Addr{}
		})
	}()
	var got []string
	for ctx.Err() == nil && len(got) == 0 {
		select {
		case err := <-done:
			t.Fatal(err)
		case <-time.After(200 * time.Millisecond):
		}
		got, _ = net.DefaultResolver.LookupHost(ctx, "gpu1.hsulab.internal")
	}
	if len(got) != 1 || got[0] != "10.77.254.251" {
		t.Fatal(got)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := net.DefaultResolver.LookupHost(t.Context(), "gpu1.hsulab.internal"); err == nil {
		t.Fatal("name still resolves after shutdown")
	}
}
