package connectview

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

// Computer is this computer's place on Connect.
type Computer struct {
	// Joined: hsulabd runs here as an enrolled machine, or runs for another account of this computer.
	Joined bool
	// MachineID is empty when hsulabd answers only to another account.
	MachineID string
}

// Network is what the commands ask of this computer. Tests replace it.
type Network struct {
	Computer func(ctx context.Context) Computer
	Lookup   func(ctx context.Context, host string) ([]netip.Addr, error)
	Dial     func(ctx context.Context, address string) (net.Conn, error)
	// OnMesh reports whether address belongs to the Connect interface of this computer and to no other one: a
	// network can hand out any address, but not on that interface.
	OnMesh func(address string) bool
}

// SystemNetwork is this computer's real network.
func SystemNetwork() Network {
	return Network{
		Computer: thisComputer,
		Lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		Dial: func(ctx context.Context, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, "tcp", address)
		},
		OnMesh: func(address string) bool {
			interfaces, err := net.Interfaces()
			if err != nil {
				return false
			}
			found := false
			for _, i := range interfaces {
				addrs, err := i.Addrs()
				if err != nil {
					return false
				}
				for _, a := range addrs {
					if n, ok := a.(*net.IPNet); ok && n.IP.String() == address {
						if !meshInterface(runtime.GOOS, i.Name) {
							return false
						}
						found = true
					}
				}
			}
			return found
		},
	}
}

// meshInterface reports whether hsulabd names its interface like this. macOS numbers it.
func meshInterface(goos, name string) bool {
	if goos == "darwin" {
		return strings.HasPrefix(name, "utun")
	}
	return name == "hsulab0"
}

func thisComputer(ctx context.Context) Computer {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var st localapi.Status
	err := localapi.NewClient(localapi.Endpoint).Get(ctx, "status", &st)
	// hsulabd talks only to its owner and administrators. For anyone else it is there, but does not answer.
	if err != nil && ctx.Err() == nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ECONNREFUSED) {
		return Computer{Joined: true}
	}
	return Computer{Joined: err == nil && st.MachineID != "" && !st.Removed, MachineID: st.MachineID}
}

// HostOf is the host programs on this computer use for m: its name when the name leads to m's Mesh address here,
// otherwise the address itself (system DNS does not know the names on every platform).
func (n Network) HostOf(ctx context.Context, m Machine) string {
	if m.Address == "" {
		return m.Host()
	}
	want, err := netip.ParseAddr(m.Address)
	if err != nil {
		return m.Host()
	}
	found, err := n.Lookup(ctx, m.Name+"."+Suffix)
	if err != nil || len(found) == 0 {
		return m.Address
	}
	for _, a := range found {
		if a.Unmap() != want {
			return m.Address
		}
	}
	return m.Name + "." + Suffix
}

// NotJoined says this computer is not on Connect, and the command that adds it.
func NotJoined() *clierr.Error {
	return &clierr.Error{Exit: clierr.ExitError, Code: "not_joined", Message: msg.T("not_joined"), Hint: msg.T("hint_not_joined")}
}

// Destination is a port of a machine that Verify proved to be that machine, seen from this computer.
type Destination struct {
	Machine Machine
	// Host is what programs use: a name that leads to IP here, or IP itself.
	Host string
	IP   string
	Port int
	// Source is this computer's own Mesh address: a connection from any other address did not go through Connect.
	Source string

	network Network
}

// errNotMesh is a connection that left through another network.
var errNotMesh = errors.New("the connection does not go through HsuLab Connect")

// Dial opens a connection to the machine and proves, before a byte is sent, that it goes through Connect: only then
// does it start at this computer's Mesh address. While a machine is away, its address leads to the default gateway,
// where anyone may answer.
func (d Destination) Dial(ctx context.Context) (net.Conn, error) {
	conn, err := d.network.Dial(ctx, net.JoinHostPort(d.IP, strconv.Itoa(d.Port)))
	if err != nil {
		return nil, err
	}
	local, err := netip.ParseAddrPort(conn.LocalAddr().String())
	if err != nil || local.Addr().Unmap().String() != d.Source || !d.network.OnMesh(d.Source) {
		_ = conn.Close()
		return nil, errNotMesh
	}
	return conn, nil
}

// Verify decides whether port of the machine with this ID can be used from here, and is the only place that does.
// This computer must be on Connect with its own Mesh address on the Connect interface, and a connection must reach
// the address Connect gives for the machine now. Otherwise the error says why, with the next step. Nothing may send a
// password, or let the system send one, before it succeeds.
func (n Network) Verify(ctx context.Context, v View, id string, port int) (Destination, error) {
	m, err := v.Find(id)
	if err != nil {
		return Destination{}, err
	}
	fail := func(exit clierr.ExitCode, code, message, hint string, err error) (Destination, error) {
		return Destination{}, &clierr.Error{Exit: exit, Code: code, Message: message, Hint: hint, Err: err}
	}
	here := n.Computer(ctx)
	if !here.Joined {
		return Destination{}, NotJoined()
	}
	if m.Address == "" {
		hint := msg.T("hint_no_address", m.Name)
		if !m.Mine {
			hint = msg.T("hint_ask_owner")
		}
		return fail(clierr.ExitError, "machine_not_on_mesh", msg.T("no_address", m.Name), hint, nil)
	}
	own := v.Addresses[here.MachineID]
	if here.MachineID == "" {
		// hsulabd answers only to its owner. For another account, the Connect interface still shows which machine this is.
		for _, address := range v.Addresses {
			if n.OnMesh(address) {
				own = address
			}
		}
	} else if own == "" {
		name := "<machine>"
		if mine, err := v.Find(here.MachineID); err == nil {
			name = mine.Name
		}
		return fail(clierr.ExitError, "computer_not_on_mesh", msg.T("computer_no_address"), msg.T("hint_no_address", name), nil)
	}
	if own == "" || !n.OnMesh(own) {
		return fail(clierr.ExitError, "no_system_network", msg.T("no_system_network", m.Name), msg.T("hint_no_system_network"), nil)
	}
	d := Destination{Machine: m, IP: m.Address, Port: port, Source: own, network: n}
	conn, err := d.Dial(ctx)
	if err == nil {
		_ = conn.Close()
		d.Host = n.HostOf(ctx, m)
		return d, nil
	}
	switch {
	case ctx.Err() != nil:
		return Destination{}, clierr.ErrCanceled
	case !m.Online:
		return fail(clierr.ExitError, "machine_offline", msg.T("offline", m.Name), msg.T("hint_offline"), err)
	case !m.Allows("TCP", port):
		hint := msg.T("hint_ask_owner")
		if m.Mine {
			hint = msg.T("hint_share_own", m.Name)
		}
		return fail(clierr.ExitForbidden, "port_not_shared", msg.T("not_shared", port, m.Name), hint, err)
	case errors.Is(err, errNotMesh):
		return fail(clierr.ExitError, "machine_not_connected", msg.T("not_connected", m.Name), msg.T("hint_not_connected"), err)
	}
	return fail(clierr.ExitError, "port_unreachable", msg.T("unreachable", port, m.Name), msg.T("hint_unreachable", m.Name, port), err)
}
