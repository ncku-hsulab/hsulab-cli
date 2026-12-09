// Package localapi is the versioned JSON API that the hsulab CLI uses to talk to the local
// hsulabd over a Unix socket (macOS, Linux) or a named pipe (Windows). Only the enrolled owner's
// OS account and local administrators may connect; the check is made on the connection's peer
// credentials before any HTTP request is read.
package localapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// Version is the API version. The path prefix changes only when the contract breaks.
const Version = "v1"

// Status is GET /v1/status.
type Status struct {
	APIVersion    string `json:"apiVersion"`
	DaemonVersion string `json:"daemonVersion"`
	MachineID     string `json:"machineId,omitempty"`
	MachineKeyID  string `json:"machineKeyId,omitempty"`
	KeyBackend    string `json:"keyBackend"`
	HardwareKey   bool   `json:"hardwareKey"`
	PolicyVersion uint64 `json:"policyVersion"`
	Connected     bool   `json:"connected"`
	Transport     string `json:"transport,omitempty"`
	AutoUpdate    bool   `json:"autoUpdate"`
	Removed       bool   `json:"removed"`
	Problem       string `json:"problem,omitempty"`
	// RosterVersion is the held administrator roster version (0 without one). RosterState is "verified", "legacy"
	// (no roster pinned), "invalid" (pinned, but none accepted) or "conflict" (the roster copies disagree; the held
	// version, if any, stays in force). DirectoryRefreshedAt is when Portal's directory
	// snapshot was last accepted (RFC 3339), empty before the first one.
	RosterVersion        uint64 `json:"rosterVersion"`
	RosterState          string `json:"rosterState"`
	DirectoryRefreshedAt string `json:"directoryRefreshedAt,omitempty"`
}

// Identity is GET /v1/identity: public material only, used by `machine add --ssh`.
type Identity struct {
	MachineKeyID string `json:"machineKeyId"`
	Ed25519      string `json:"ed25519PublicKey"`
	X25519       string `json:"x25519PublicKey"`
}

// Backend is what the API calls into. The daemon implements it.
type Backend interface {
	Status(ctx context.Context) (Status, error)
	Identity(ctx context.Context) (Identity, error)
	// Genesis pins the enrolling signer set and accepts version 1 of the machine policy. It is
	// only allowed while no policy exists yet; the enrolling CLI calls it over SSH (method B).
	Genesis(ctx context.Context, req GenesisRequest) (uint64, error)
	// Restart asks the service manager to restart the daemon after the response is written.
	Restart(ctx context.Context) error
}

// GenesisRequest is the body of POST /v1/genesis: the pinned enrolling signers and the signed
// version-1 machine policy envelope they produced.
type GenesisRequest struct {
	Signers  []policy.SignerChain `json:"signers"`
	Envelope json.RawMessage      `json:"envelope"`
	// MachineProof is the device-link chain from the owner's root to this machine's key, with the
	// machine's Noise key (the MACHINE link signed at enrollment approval). Optional; without it the
	// daemon cannot originate forwards.
	MachineProof []policy.Envelope `json:"machineProof,omitempty"`
}

// ResetLockRequest is the body of POST /v1/reset-lock: the owner's new signer chain after a chain reset.
type ResetLockRequest struct {
	Signers []policy.SignerChain `json:"signers"`
}

// ResetLockBackend is implemented by a daemon that can sign a local reset-lock version (PROTOCOL 12.1a,
// I4). The result is the signed envelope; the CLI uploads it to Connect, and the daemon takes it back
// through the relay like any other version.
type ResetLockBackend interface {
	ResetLock(ctx context.Context, req ResetLockRequest) (json.RawMessage, error)
}

// Problem is the error body. Codes are stable.
type Problem struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Handler serves /v1/... for backend.
func Handler(b Backend) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		st, err := b.Status(r.Context())
		respond(w, st, err)
	})
	mux.HandleFunc("GET /v1/identity", func(w http.ResponseWriter, r *http.Request) {
		id, err := b.Identity(r.Context())
		respond(w, id, err)
	})
	// Machine authority (the signer set, the genesis policy, a reset-lock version, the daemon itself) needs
	// administrator access on the peer, not only the owner's account. See requireAdministrator.
	mux.HandleFunc("POST /v1/genesis", requireAdministrator(func(w http.ResponseWriter, r *http.Request) {
		var req GenesisRequest
		body := http.MaxBytesReader(w, r.Body, 1<<20)
		if err := json.NewDecoder(body).Decode(&req); err != nil {
			writeProblem(w, http.StatusBadRequest, "bad_request", "genesis request is not valid JSON or is larger than 1 MiB")
			return
		}
		version, err := b.Genesis(r.Context(), req)
		respond(w, map[string]uint64{"version": version}, err)
	}))
	mux.HandleFunc("POST /v1/restart", requireAdministrator(func(w http.ResponseWriter, r *http.Request) {
		if err := b.Restart(r.Context()); err != nil {
			respond(w, nil, err)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	if rb, ok := b.(ResetLockBackend); ok {
		mux.HandleFunc("POST /v1/reset-lock", requireAdministrator(func(w http.ResponseWriter, r *http.Request) {
			var req ResetLockRequest
			body := http.MaxBytesReader(w, r.Body, 1<<20)
			if err := json.NewDecoder(body).Decode(&req); err != nil {
				writeProblem(w, http.StatusBadRequest, "bad_request", "reset-lock request is not valid JSON")
				return
			}
			out, err := rb.ResetLock(r.Context(), req)
			respond(w, out, err)
		}))
	}
	// HsuLab Connect forwards (connect.go): only when the backend runs them.
	if cb, ok := b.(ConnectBackend); ok {
		registerConnect(mux, cb)
	}
	if sb, ok := b.(ConnectSyncBackend); ok {
		mux.HandleFunc("POST /v1/connect/sync", func(w http.ResponseWriter, r *http.Request) {
			respond(w, nil, sb.ConnectSync(r.Context()))
		})
	}
	mux.HandleFunc("/v1/", func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, http.StatusNotFound, "not_found", "no such API endpoint: "+r.URL.Path)
	})
	return mux
}

func respond(w http.ResponseWriter, value any, err error) {
	if err != nil {
		status := http.StatusInternalServerError
		var p *Problem
		code := "internal"
		msg := err.Error()
		if errors.As(err, &p) {
			code, msg = p.Code, p.Message
			status = http.StatusUnprocessableEntity
		}
		writeProblem(w, status, code, msg)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func writeProblem(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(Problem{Code: code, Message: msg})
}

// Allowlist decides which peers may call the API.
type Allowlist struct {
	// UIDs are the Unix user IDs allowed to connect; 0 (root) is always included.
	UIDs []int
	// SIDs are Windows security identifiers allowed to connect (owner and Administrators are
	// enforced by the pipe ACL; this list is checked as a second layer when the peer's token is known).
	SIDs []string
}

// Allows reports whether a Unix peer uid may connect.
func (a Allowlist) Allows(uid int) bool {
	if uid == 0 {
		return true
	}
	for _, u := range a.UIDs {
		if u == uid {
			return true
		}
	}
	return false
}

// Client calls the local API. Dial is the transport (socket or pipe).
type Client struct {
	HTTP *http.Client
}

// NewClient returns a client that dials the platform endpoint at path.
func NewClient(path string) *Client {
	return &Client{HTTP: &http.Client{Transport: &http.Transport{DialContext: dialer(path)}}}
}

// Get decodes GET /v1/<path> into out.
func (c *Client) Get(ctx context.Context, path string, out any) error {
	return c.do(ctx, http.MethodGet, path, nil, out)
}

// Post sends body to POST /v1/<path> and decodes the response into out, when out is non-nil.
func (c *Client) Post(ctx context.Context, path string, body []byte, out any) error {
	return c.do(ctx, http.MethodPost, path, body, out)
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, out any) error {
	var rd io.Reader
	if body != nil {
		rd = strings.NewReader(string(body))
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://hsulabd/"+Version+"/"+strings.TrimPrefix(path, "/"), rd)
	if err != nil {
		return err
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode >= 300 {
		var p Problem
		_ = json.NewDecoder(io.LimitReader(res.Body, 1<<16)).Decode(&p)
		if p.Code == "" {
			p.Code = "http_" + http.StatusText(res.StatusCode)
		}
		return &Problem{Code: p.Code, Message: p.Message}
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(out)
}

func (p *Problem) Error() string { return p.Message }

// ErrNoDaemon means the socket or pipe is not there or refuses connections.
var ErrNoDaemon = errors.New("hsulabd is not running")
