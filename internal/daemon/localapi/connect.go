package localapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
)

// ConnectBackend serves HsuLab Connect forwards (design section 4.5). The daemon implements it
// when forwarding is running; without it the /v1/connect routes do not exist.
type ConnectBackend interface {
	ConnectStatus(ctx context.Context) (ConnectStatus, error)
	ConnectSetAccess(ctx context.Context, req ConnectAccess) error
	ConnectSetService(ctx context.Context, req ConnectServiceToggle) error
	// ConnectMachineAddress returns the loopback address of a machine the access view lists, and names it in the hosts
	// file (POST /v1/connect/address). `hsulab connect port` agents listen there.
	ConnectMachineAddress(ctx context.Context, req ConnectMachineRef) (ConnectMachineAddress, error)
	// ConnectReleaseAddress drops the name an owner requested for a machine outside the access view
	// (POST /v1/connect/address/release). The machine's address stays allocated to it.
	ConnectReleaseAddress(ctx context.Context, req ConnectMachineRef) error
	// ConnectSSH opens an SSH tunnel to a machine of the access view and returns the spliced
	// connection (POST /v1/ssh/proxy). The result is a raw byte stream to the machine's sshd.
	ConnectSSH(ctx context.Context, machine, account string) (io.ReadWriteCloser, error)
	// ConnectTrust pins a machine's changed Noise key after the person confirmed it (POST /v1/connect/trust).
	ConnectTrust(ctx context.Context, req ConnectTrust) error
}

// ConnectTrust is the body of POST /v1/connect/trust: the machine whose changed key the person confirmed.
type ConnectTrust struct {
	MachineID string `json:"machineId"`
}

// ConnectSyncBackend is implemented by the daemon's backend: POST /v1/connect/sync asks the relay
// to resend the owner's AccessView. The CLI no longer pushes its own snapshot.
type ConnectSyncBackend interface {
	ConnectSync(ctx context.Context) error
}

// ConnectStatus is GET /v1/connect/status.
type ConnectStatus struct {
	Mounts        []ConnectMount `json:"mounts"`
	ActiveStreams int            `json:"activeStreams"`
	// Alerts are messages the person must act on, such as a machine whose Noise key changed.
	Alerts []string `json:"alerts,omitempty"`
}

// ConnectMount is one declared service the person mounts. The service listens on Address:Port, and Host is the name of
// the machine ("<machine>.hsulab.internal"), which resolves to Address.
type ConnectMount struct {
	MachineID string `json:"machineId"`
	Machine   string `json:"machine"`
	Service   string `json:"service"`
	Port      int    `json:"port"`
	Host      string `json:"host"`
	Address   string `json:"address,omitempty"`
	Enabled   bool   `json:"enabled"`
	Listening bool   `json:"listening"`
	Problem   string `json:"problem,omitempty"`
}

// ConnectMachineRef is the body of POST /v1/connect/address: the machine whose address the caller wants. Machine is the
// name the caller knows the machine by; the daemon answers with the current name.
type ConnectMachineRef struct {
	MachineID string `json:"machineId"`
	Machine   string `json:"machine,omitempty"`
}

// ConnectMachineAddress is the answer of POST /v1/connect/address.
type ConnectMachineAddress struct {
	Machine string `json:"machine"`
	Address string `json:"address"`
	Host    string `json:"host"`
}

// ConnectAccess is the body of POST /v1/connect/access: the machines and services this person can
// reach, as Connect lists them. The daemon has no user token, so the CLI supplies this snapshot.
type ConnectAccess struct {
	Machines []ConnectMachine `json:"machines"`
}

// ConnectMachine is one reachable machine. NoiseKey is the machine's X25519 public key, base64url
// without padding, when Connect provides it; without it the forward reports target_key_unknown.
type ConnectMachine struct {
	ID       string           `json:"id"`
	Name     string           `json:"name"`
	NoiseKey string           `json:"noiseKey,omitempty"`
	Owner    bool             `json:"owner"`
	Services []ConnectService `json:"services"`
}

// ConnectService is one published service on a machine.
type ConnectService struct {
	Name    string `json:"name"`
	Port    int    `json:"port"`
	GrantID string `json:"grantId,omitempty"`
}

// ConnectServiceToggle is the body of POST /v1/connect/service.
type ConnectServiceToggle struct {
	MachineID string `json:"machineId"`
	Service   string `json:"service"`
	Enabled   bool   `json:"enabled"`
}

// registerConnect adds the /v1/connect routes to mux.
func registerConnect(mux *http.ServeMux, b ConnectBackend) {
	mux.HandleFunc("GET /v1/connect/status", func(w http.ResponseWriter, r *http.Request) {
		st, err := b.ConnectStatus(r.Context())
		respond(w, st, err)
	})
	mux.HandleFunc("POST /v1/connect/access", func(w http.ResponseWriter, r *http.Request) {
		var req ConnectAccess
		if !decodeBody(w, r, &req) {
			return
		}
		respond(w, nil, b.ConnectSetAccess(r.Context(), req))
	})
	mux.HandleFunc("POST /v1/connect/service", func(w http.ResponseWriter, r *http.Request) {
		var req ConnectServiceToggle
		if !decodeBody(w, r, &req) {
			return
		}
		respond(w, nil, b.ConnectSetService(r.Context(), req))
	})
	mux.HandleFunc("POST /v1/ssh/proxy", func(w http.ResponseWriter, r *http.Request) {
		serveSSHProxy(w, r, b)
	})
	mux.HandleFunc("POST /v1/connect/trust", func(w http.ResponseWriter, r *http.Request) {
		var req ConnectTrust
		if !decodeBody(w, r, &req) {
			return
		}
		respond(w, nil, b.ConnectTrust(r.Context(), req))
	})
	mux.HandleFunc("POST /v1/connect/address", func(w http.ResponseWriter, r *http.Request) {
		var req ConnectMachineRef
		if !decodeBody(w, r, &req) {
			return
		}
		out, err := b.ConnectMachineAddress(r.Context(), req)
		respond(w, out, err)
	})
	mux.HandleFunc("POST /v1/connect/address/release", func(w http.ResponseWriter, r *http.Request) {
		var req ConnectMachineRef
		if !decodeBody(w, r, &req) {
			return
		}
		respond(w, nil, b.ConnectReleaseAddress(r.Context(), req))
	})
}

// decodeBody reads a JSON body of at most 1 MiB. On failure it writes the error and returns false.
func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	body := http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(body).Decode(v); err != nil {
		writeProblem(w, http.StatusBadRequest, "bad_request", "request body is not valid JSON or is larger than 1 MiB")
		return false
	}
	return true
}
