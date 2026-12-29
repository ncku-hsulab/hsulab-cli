package connectview

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/google/uuid"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/names"
)

// PortRange is a range of ports a share opens. Protocol is TCP or UDP.
type PortRange struct {
	Protocol string
	From, To int
}

// access is what one signed grant opens to the person.
type access struct {
	all    bool
	ranges []PortRange
	ssh    bool
	// owner: the share for the owner's other computers, the only one hsulabd takes SSH from a computer for.
	owner bool
}

// Declared is a service the machine's owner registered.
type Declared struct {
	Name     string
	Protocol string
	Port     int
}

// Machine is one machine and what the person may use on it.
type Machine struct {
	ID       string
	Name     string
	Owner    string // username; empty for a lab machine
	Mine     bool
	Online   bool
	Address  string // Mesh address; empty until the machine joined the Mesh
	Declared []Declared
	// Accounts are the login names the person may use over SSH.
	Accounts []string
	// Terminal is the page of the web terminal, when the machine lets it in and the person has an account there.
	Terminal string

	known, terminal bool // the machine's page was read; its policy admits the web terminal
	noSSH, noCert   bool // SSH, or signing in to it with a Connect certificate, is off

	access []access
	// shadowed: another machine answers to the same name on this computer, so only the address is certain.
	shadowed bool
}

// Host is how the machine is addressed: its name, or its Mesh address when the name belongs to another machine.
func (m Machine) Host() string {
	if m.shadowed && m.Address != "" {
		return m.Address
	}
	return m.Name + "." + Suffix
}

// Allows reports whether a share opens protocol (TCP or UDP) and port to the person. It explains a failure and fills
// lists; the machine itself decides every connection.
func (m Machine) Allows(protocol string, port int) bool {
	for _, a := range m.access {
		if a.all {
			return true
		}
		for _, r := range a.ranges {
			if r.Protocol == protocol && r.From <= port && port <= r.To {
				return true
			}
		}
	}
	return false
}

// AllowsSSH reports whether ssh on this computer can log in. hsulabd takes port 22 only from its owner's own computers,
// through their share, which must name accounts (internal/daemon/mesh/ssh_owner.go). A share for a person or a role
// that names accounts opens the web terminal instead.
func (m Machine) AllowsSSH() bool {
	return m.Mine && !m.noSSH && !m.noCert && slices.ContainsFunc(m.access, func(a access) bool { return a.owner && a.logsIn() })
}

func (a access) logsIn() bool { return a.ssh && (Machine{access: []access{a}}).Allows("TCP", 22) }

// allowsTerminal: without the machine's page, a share that names accounts is all there is to go by, as on the Portal.
func (m Machine) allowsTerminal() bool {
	if !m.terminal || m.noSSH {
		return false
	}
	if m.known {
		return len(m.Accounts) > 0
	}
	return slices.ContainsFunc(m.access, func(a access) bool { return !a.owner && a.logsIn() })
}

func (m Machine) allPorts() bool {
	return slices.ContainsFunc(m.access, func(a access) bool { return a.all })
}

// Service is one row of `connect service list`.
type Service struct {
	Machine   string `json:"machine"`
	MachineID string `json:"machineId"`
	Type      string `json:"type"`
	Name      string `json:"name"`
	Address   string `json:"address"`
	Host      string `json:"host"`
	IP        string `json:"ip,omitempty"`
	Protocol  string `json:"protocol"`
	// Port is one port. A share of a range or of every port has Ports instead ("8000-8100", "all").
	Port   int    `json:"port,omitempty"`
	Ports  string `json:"ports,omitempty"`
	Online bool   `json:"online"`
	Mine   bool   `json:"mine"`
	// Via is "terminal" for SSH that works only in the browser: Address and Open are its page then.
	Via string `json:"via,omitempty"`
	// Open is the exact command or URL that opens it; empty when the address is all there is.
	Open string `json:"open,omitempty"`
}

// Service describes one port of m.
func (m Machine) Service(name, protocol string, port int) Service {
	t := TypeOf(protocol, port)
	account := ""
	if len(m.Accounts) == 1 {
		account = m.Accounts[0]
	}
	if name == "" {
		if name = t.Key; name == "other" {
			name = strings.ToLower(protocol) + "-" + strconv.Itoa(port)
		}
	}
	s := m.row(name, protocol)
	s.Type, s.Port = t.Key, port
	s.Address = s.Host + ":" + strconv.Itoa(port)
	s.Open = Link(t, runtime.GOOS, m.Name, s.Host, account, port)
	return s
}

func (m Machine) row(name, protocol string) Service {
	host := m.Host()
	return Service{
		Machine: m.Name, MachineID: m.ID, Type: "other", Name: name, Address: host, Host: host, IP: m.Address,
		Protocol: protocol, Online: m.Online, Mine: m.Mine,
	}
}

// Services lists what the person may use on m: the declared services a share opens, SSH, and then the shared ports
// nobody declared.
func (m Machine) Services() []Service {
	out := []Service{}
	seen := map[PortRange]bool{}
	add := func(name, protocol string, port int) {
		transport := "TCP"
		if protocol == "UDP" {
			transport = "UDP"
		}
		key := PortRange{transport, port, port}
		if seen[key] || !m.Allows(transport, port) || (transport == "TCP" && port == 22 && !m.AllowsSSH()) {
			return
		}
		seen[key] = true
		out = append(out, m.Service(name, protocol, port))
	}
	for _, d := range m.Declared {
		add(d.Name, d.Protocol, d.Port)
	}
	add("", "TCP", 22)
	if m.Terminal != "" && !m.AllowsSSH() {
		s := m.row("ssh", "HTTPS")
		s.Type, s.Via, s.Address, s.Open = "ssh", "terminal", m.Terminal, m.Terminal
		if u, err := url.Parse(m.Terminal); err == nil {
			s.Host, s.IP = u.Hostname(), ""
		}
		out = append(out, s)
	}
	if m.allPorts() {
		s := m.row("all-ports", "TCP+UDP")
		s.Ports = "all"
		return append(out, s)
	}
	for _, a := range m.access {
		for _, r := range a.ranges {
			if r.From == r.To {
				add("", r.Protocol, r.From)
				continue
			}
			if seen[r] {
				continue
			}
			seen[r] = true
			span := fmt.Sprintf("%d-%d", r.From, r.To)
			s := m.row(strings.ToLower(r.Protocol)+"-"+span, r.Protocol)
			s.Ports, s.Address = span, s.Host+":"+span
			out = append(out, s)
		}
	}
	return out
}

// View is every machine the person can use.
type View struct {
	Machines []Machine
	// Addresses are the Mesh addresses of all machines by ID, this computer's included.
	Addresses map[string]string
}

// ReadNetwork returns only the Mesh facts visible to the signed-in caller.
func ReadNetwork(ctx context.Context, api *connectapi.ClientWithResponses) (*connectapi.MeshNetwork, error) {
	network, err := api.GetMeshNetworkWithResponse(ctx)
	if err != nil {
		return nil, err
	}
	if network.JSON200 == nil {
		return nil, apiError(network.StatusCode(), network.Body)
	}
	return network.JSON200, nil
}

// Read asks Connect for the person's machines and the shares they are in. With only (a name or ID) it reads the
// declared services of that machine alone.
func Read(ctx context.Context, f *cmdutil.Factory, only string) (View, error) {
	api, err := connectapi.NewAuthorizedClient(f.HTTP(), connectapi.NewTokens(f.Portal))
	if err != nil {
		return View{}, err
	}
	scope := connectapi.ListMachinesParamsScopeMine
	list, err := api.ListMachinesWithResponse(ctx, &connectapi.ListMachinesParams{Scope: &scope})
	if err != nil {
		return View{}, err
	}
	if list.JSON200 == nil {
		return View{}, apiError(list.StatusCode(), list.Body)
	}
	network, err := ReadNetwork(ctx, api)
	if err != nil {
		return View{}, err
	}
	view, err := build(list.JSON200.Items, *network)
	if err != nil {
		return View{}, err
	}
	if err := view.readDetails(ctx, api, only); err != nil {
		return View{}, err
	}
	config, err := f.Config()
	if err != nil {
		return View{}, err
	}
	view.addTerminals(config.PortalURL())
	return view, nil
}

// addTerminals fills in the web terminal's page (the Portal's features/terminal/url.ts).
func (v *View) addTerminals(portal string) {
	for i := range v.Machines {
		if m := &v.Machines[i]; m.allowsTerminal() {
			query := url.Values{"machine": {m.Name}}
			if len(m.Accounts) == 1 {
				query.Set("account", m.Accounts[0])
			}
			m.Terminal = strings.TrimSuffix(portal, "/") + "/terminal.html?" + query.Encode()
		}
	}
}

// build joins the machine list with the shares of the network. A source is the person's when Connect marks it
// (`mine`) or when it lists one of their computers, as on the Portal; an account label never counts.
func build(items []connectapi.Machine, network connectapi.MeshNetwork) (View, error) {
	mine := map[string]bool{}
	computers := map[string]bool{}
	for _, m := range items {
		mine[m.Id.String()] = m.Mine
		computers[m.Id.String()] = m.Mine && m.Kind == connectapi.MachineKindPERSONAL
	}
	sources := map[string]bool{}
	owners, terminals := map[string]bool{}, map[string]bool{}
	for _, s := range network.Selectors {
		owners[s.Id] = s.Type == "owner-machines"
		terminals[s.Id] = s.Type == "web-terminal"
		switch s.Type {
		case "owner-machines", "user", "role", "group":
			sources[s.Id] = s.Mine != nil && *s.Mine || slices.ContainsFunc(s.Members, func(id string) bool { return computers[id] })
		}
	}
	shares := map[string][]access{}
	terminal := map[string]bool{}
	for _, g := range network.Grants {
		if terminals[g.Selector] {
			terminal[g.To.String()] = true
		}
		if !sources[g.Selector] {
			continue
		}
		a := access{ssh: g.Ssh, owner: owners[g.Selector]}
		if word, err := g.Ports.AsMeshNetworkGrantsPorts0(); err == nil && word == connectapi.MeshNetworkGrantsPorts0All {
			a.all = true
		} else {
			ranges, err := g.Ports.AsMeshNetworkGrantsPorts1()
			if err != nil {
				return View{}, fmt.Errorf("read the shares of %s: %w", g.To, err)
			}
			for _, r := range ranges {
				a.ranges = append(a.ranges, PortRange{Protocol: string(r.Proto), From: r.From, To: r.To})
			}
		}
		if a.all || len(a.ranges) > 0 {
			shares[g.To.String()] = append(shares[g.To.String()], a)
		}
	}
	view := View{Addresses: map[string]string{}}
	for _, n := range network.Nodes {
		// Names and addresses end up in commands, URLs and mount entries: only the forms Connect defines pass.
		if !names.ValidLabel(n.Name) {
			continue
		}
		id := n.Id.String()
		m := Machine{ID: id, Name: n.Name, Owner: n.Owner, Mine: mine[id], Online: n.Online, access: shares[id], terminal: terminal[id]}
		if n.Address != nil {
			if ip, err := netip.ParseAddr(*n.Address); err == nil {
				m.Address = ip.String()
				view.Addresses[id] = m.Address
			}
		}
		if m.Mine || len(m.access) > 0 {
			view.Machines = append(view.Machines, m)
		}
	}
	slices.SortStableFunc(view.Machines, func(a, b Machine) int {
		if a.Mine != b.Mine {
			if a.Mine {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Owner, b.Owner))
	})
	taken := map[string]bool{}
	for i := range view.Machines {
		m := &view.Machines[i]
		m.shadowed = taken[m.Name]
		taken[m.Name] = true
	}
	return view, nil
}

// readDetails fills the declared services and login accounts. A machine whose page the person may not open keeps only
// its shared ports.
func (v *View) readDetails(ctx context.Context, api *connectapi.ClientWithResponses, only string) error {
	var wg sync.WaitGroup
	slots := make(chan struct{}, 6)
	errs := make([]error, len(v.Machines))
	for i := range v.Machines {
		m := &v.Machines[i]
		if only != "" && m.Name != only && m.ID != only {
			continue
		}
		id, err := uuid.Parse(m.ID)
		if err != nil {
			return err
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			detail, err := api.GetMachineWithResponse(ctx, id)
			switch {
			case err != nil:
				errs[i] = err
			case detail.JSON200 != nil:
				m.known = true
				m.noSSH, m.noCert = sshOff(detail.JSON200)
				for _, s := range detail.JSON200.Services {
					m.Declared = append(m.Declared, Declared{Name: s.Name, Protocol: string(s.Protocol), Port: s.Port})
				}
				if login := detail.JSON200.SshLogin; login != nil {
					m.Accounts = login.Accounts
				}
			case detail.StatusCode() != http.StatusForbidden && detail.StatusCode() != http.StatusNotFound:
				errs[i] = apiError(detail.StatusCode(), detail.Body)
			}
		})
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// sshOff reads the machine's SSH switches. Turning one off applies before the owner signs it (reductions). A limited
// view has no policy and says nothing.
func sshOff(m *connectapi.MachineDetail) (ssh, cert bool) {
	off := func(b *bool) bool { return b == nil || !*b }
	if m.Policy != nil && m.Policy.Ssh != nil {
		ssh, cert = off(m.Policy.Ssh.Enabled), off(m.Policy.Ssh.PortalCert)
	}
	if m.Reductions != nil {
		for _, r := range *m.Reductions {
			ssh = ssh || r.Kind == "disable_ssh"
			cert = cert || r.Kind == "disable_portal_cert"
		}
	}
	return ssh, cert
}

// Find returns the machine with this name or ID. The person's own machine wins over another with the same name.
func (v View) Find(ref string) (Machine, error) {
	ref = strings.TrimSuffix(strings.ToLower(ref), "."+Suffix)
	for _, m := range v.Machines {
		if m.Name == ref || m.ID == ref {
			var same []string
			for _, other := range v.Machines {
				if other.Name == ref && !other.Mine {
					same = append(same, other.ID)
				}
			}
			if !m.Mine && m.Name == ref && len(same) > 1 {
				return Machine{}, &clierr.Error{
					Exit: clierr.ExitUsage, Code: "machine_ambiguous", Message: msg.T("machine_ambiguous", ref),
					Hint: msg.T("hint_machine_ambiguous", strings.Join(same, ", ")), Details: map[string]any{"machines": same},
				}
			}
			return m, nil
		}
	}
	return Machine{}, &clierr.Error{
		Exit: clierr.ExitNotFound, Code: "machine_not_found", Message: msg.T("machine_not_found", ref), Hint: msg.T("hint_machine_list"),
	}
}

func apiError(status int, body []byte) error {
	var problem struct {
		Code   string `json:"code"`
		Detail string `json:"detail"`
		Title  string `json:"title"`
	}
	_ = json.Unmarshal(body, &problem)
	exit := clierr.ExitError
	switch status {
	case http.StatusUnauthorized:
		exit = clierr.ExitAuth
	case http.StatusForbidden:
		exit = clierr.ExitForbidden
	case http.StatusNotFound:
		exit = clierr.ExitNotFound
	case http.StatusTooManyRequests:
		exit = clierr.ExitRateLimited
	}
	return &clierr.Error{
		Exit: exit, Code: cmp.Or(problem.Code, "http_"+strconv.Itoa(status)),
		Message: cmp.Or(problem.Detail, problem.Title, http.StatusText(status)),
	}
}
