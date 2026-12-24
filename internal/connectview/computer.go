package connectview

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"strconv"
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
	Dial     func(ctx context.Context, address string) error
	// Local reports whether address belongs to one of this computer's interfaces.
	Local func(address string) bool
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
		Dial: func(ctx context.Context, address string) error {
			d := net.Dialer{Timeout: 5 * time.Second}
			conn, err := d.DialContext(ctx, "tcp", address)
			if err != nil {
				return err
			}
			return conn.Close()
		},
		Local: func(address string) bool {
			addrs, _ := net.InterfaceAddrs()
			for _, a := range addrs {
				if n, ok := a.(*net.IPNet); ok && n.IP.String() == address {
					return true
				}
			}
			return false
		},
	}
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

// Reach connects to port on m once and returns the host that worked, or says why nothing answers there and what to
// do. It tries first and explains afterwards: only the machine decides whether the connection is allowed.
func (n Network) Reach(ctx context.Context, v View, m Machine, port int) (string, error) {
	here := n.Computer(ctx)
	fail := func(exit clierr.ExitCode, code, message, hint string, err error) error {
		return &clierr.Error{Exit: exit, Code: code, Message: message, Hint: hint, Err: err}
	}
	if m.Address == "" {
		if !here.Joined {
			return "", NotJoined()
		}
		hint := msg.T("hint_no_address", m.Name)
		if !m.Mine {
			hint = msg.T("hint_ask_owner")
		}
		return "", fail(clierr.ExitError, "machine_not_on_mesh", msg.T("no_address", m.Name), hint, nil)
	}
	host := n.HostOf(ctx, m)
	err := n.Dial(ctx, net.JoinHostPort(host, strconv.Itoa(port)))
	if err == nil {
		return host, nil
	}
	if ctx.Err() != nil {
		return "", clierr.ErrCanceled
	}
	own := v.Addresses[here.MachineID]
	switch {
	case !here.Joined:
		return "", NotJoined()
	case !m.Online:
		return "", fail(clierr.ExitError, "machine_offline", msg.T("offline", m.Name), msg.T("hint_offline"), err)
	case !m.Allows("TCP", port):
		hint := msg.T("hint_ask_owner")
		if m.Mine {
			hint = msg.T("hint_share_own", m.Name)
		}
		return "", fail(clierr.ExitForbidden, "port_not_shared", msg.T("not_shared", port, m.Name), hint, err)
	case own == "" && here.MachineID != "":
		name := "<machine>"
		for _, mine := range v.Machines {
			if mine.ID == here.MachineID {
				name = mine.Name
			}
		}
		return "", fail(clierr.ExitError, "computer_not_on_mesh", msg.T("computer_no_address"), msg.T("hint_no_address", name), err)
	case own != "" && !n.Local(own):
		return "", fail(clierr.ExitError, "no_system_network", msg.T("no_system_network", m.Name), msg.T("hint_no_system_network"), err)
	}
	return "", fail(clierr.ExitError, "port_unreachable", msg.T("unreachable", port, m.Name), msg.T("hint_unreachable", m.Name, port), err)
}
