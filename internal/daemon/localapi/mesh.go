//go:build connect2

package localapi

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/names"
)

const meshDialPath = "/v1/connect/dial"

type meshDialRequest struct {
	Host string `json:"host"`
	Port uint16 `json:"port"`
}

// MeshHost accepts one machine label or its exact internal DNS name. Returning
// the full name also keeps numeric short labels out of host IP parsing.
func MeshHost(host string) (string, bool) {
	const tail = ".hsulab.internal"
	if len(host) > 63+len(tail)+1 {
		return "", false
	}
	for i := range len(host) {
		if host[i] >= 128 {
			return "", false
		}
	}
	label := strings.ToLower(host)
	if strings.HasSuffix(label, tail+".") {
		label = strings.TrimSuffix(label, ".")
	}
	label = strings.TrimSuffix(label, tail)
	if !names.ValidLabel(label) {
		return "", false
	}
	return label + tail, true
}

func (cfg MeshDialConfig) permits(p Peer, windows bool) bool {
	if windows {
		// A missing pipe token also has UID zero. Only an actual owner or
		// LocalSystem SID is sufficient for an owner's outgoing connection.
		return p.SID != "" && (p.SID == "S-1-5-18" || strings.EqualFold(p.SID, cfg.OwnerSID))
	}
	if p.SID != "" || p.UID < 0 || (p.UID == 0 && !p.Administrator) {
		return false
	}
	return (Allowlist{UIDs: []int{cfg.OwnerUID}}).Allows(p.UID)
}

func registerMeshDial(mux *http.ServeMux, cfg MeshDialConfig) {
	mux.HandleFunc("POST "+meshDialPath, func(w http.ResponseWriter, r *http.Request) {
		p, ok := PeerFrom(r.Context())
		if !ok || !cfg.permits(p, runtime.GOOS == "windows") {
			writeProblem(w, http.StatusForbidden, "mesh_owner_required", "Only the machine owner or system account can use this connection")
			return
		}
		var req meshDialRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF {
			writeProblem(w, http.StatusBadRequest, "bad_request", "Invalid mesh request")
			return
		}
		host, valid := MeshHost(req.Host)
		if !valid || req.Port == 0 {
			writeProblem(w, http.StatusBadRequest, "bad_request", "An internal machine name and port are required")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		stream, err := cfg.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(req.Port))))
		cancel()
		if err != nil || stream == nil {
			writeProblem(w, http.StatusBadGateway, "mesh_unavailable", "Check that the machine is online and the port is shared with you")
			return
		}
		serveTunnel(w, stream)
	})
}

// DialMesh opens a raw TCP connection via the authenticated local daemon.
// The returned reader includes any response bytes already buffered by HTTP.
func DialMesh(ctx context.Context, endpoint, host string, port uint16) (net.Conn, *bufio.Reader, error) {
	open, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return dialTunnel(open, endpoint, meshDialPath, meshDialRequest{Host: host, Port: port})
}
