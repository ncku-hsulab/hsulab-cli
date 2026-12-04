package machinecmd

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// policyConnect serves the policy draft from a machine's own policy store and feeds uploads back into
// it, so a test passes only when hsulabd itself would accept the signed version.
type policyConnect struct {
	t       *testing.T
	store   *policystore.Store
	chain   string
	uploads int
	// conflictOnce answers the first upload with 409, as when another change lands first.
	conflictOnce bool
}

func (p *policyConnect) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/device-keys", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, p.chain)
	})
	mux.HandleFunc("GET /api/v1/machines/{id}/policy/draft", func(w http.ResponseWriter, _ *http.Request) {
		doc, err := p.store.Policy()
		if err != nil {
			p.t.Fatal(err)
		}
		version, head := p.store.Version()
		raw, _ := json.Marshal(doc)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"version": version + 1, "prevHash": head, "payload": policy.EncodeBase64URL(raw)})
	})
	mux.HandleFunc("POST /api/v1/machines/{id}/policy", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		p.uploads++
		if p.conflictOnce {
			p.conflictOnce = false
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"code":"version_conflict","title":"stale version"}`)
			return
		}
		if _, err := p.store.Accept(body, time.Now()); err != nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = io.WriteString(w, `{"code":"policy_rejected","detail":"`+err.Error()+`"}`)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{}`)
	})
	return mux
}

// enrolledStore returns a policy store holding an accepted version 1 signed by key, as after machine add.
func enrolledStore(t *testing.T) (*policyConnect, *connectapi.ClientWithResponses, *deviceKey) {
	t.Helper()
	fc, _, enrollAPI, key, st, machine := newFixtures(t)
	ssh := &fakeSSH{t: t, store: st, identity: localapi.Identity{
		MachineKeyID: machine.KeyID(),
		Ed25519:      policy.EncodeBase64URL(machine.Ed25519Public()),
		X25519:       policy.EncodeBase64URL(machine.X25519Public()),
	}}
	if _, err := enrollSSH(context.Background(), ssh, enrollAPI, key, "ops@gpu1.example.edu", "gpu1", "PERSONAL", "", time.Now); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	pc := &policyConnect{t: t, store: st, chain: fc.chain}
	srv := httptest.NewServer(pc.handler())
	t.Cleanup(srv.Close)
	api, err := connectapi.NewClientWithResponses(srv.URL + "/api/v1")
	if err != nil {
		t.Fatal(err)
	}
	return pc, api, key
}

func TestEditServicesSignsAVersionTheMachineAccepts(t *testing.T) {
	pc, api, key := enrolledStore(t)
	id := uuid.MustParse(testMachineID)
	add := func(services []policy.Service) ([]policy.Service, error) {
		return append(services, policy.Service{Name: "web", Protocol: "HTTP", Port: 8000, PublicRoute: true}), nil
	}
	version, services, err := editServices(context.Background(), api, key, id, add)
	if err != nil {
		t.Fatalf("editServices: %v", err)
	}
	if version != 2 || len(services) != 1 {
		t.Fatalf("version %d services %+v", version, services)
	}
	doc, err := pc.store.Policy()
	if err != nil || len(doc.Services) != 1 || !doc.Services[0].PublicRoute || doc.Services[0].Port != 8000 {
		t.Fatalf("the machine runs %+v (%v)", doc.Services, err)
	}
	// Turning publicRoute off and removing are further versions on the same chain.
	_, _, err = editServices(context.Background(), api, key, id, func(s []policy.Service) ([]policy.Service, error) {
		s[0].PublicRoute = false
		return s, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if doc, _ := pc.store.Policy(); doc.Services[0].PublicRoute {
		t.Fatal("publicRoute stayed on")
	}
	if v, _ := pc.store.Version(); v != 3 {
		t.Fatalf("machine policy version %d, want 3", v)
	}
}

func TestEditServicesRetriesAfterConflict(t *testing.T) {
	pc, api, key := enrolledStore(t)
	pc.conflictOnce = true
	_, _, err := editServices(context.Background(), api, key, uuid.MustParse(testMachineID), func(s []policy.Service) ([]policy.Service, error) {
		return append(s, policy.Service{Name: "ssh", Protocol: "TCP", Port: 22}), nil
	})
	if err != nil || pc.uploads != 2 {
		t.Fatalf("want a retry after 409: err=%v uploads=%d", err, pc.uploads)
	}
}

func TestEditServicesStopsOnEditError(t *testing.T) {
	pc, api, key := enrolledStore(t)
	_, _, err := editServices(context.Background(), api, key, uuid.MustParse(testMachineID), func([]policy.Service) ([]policy.Service, error) {
		return nil, noService("web")
	})
	if clierr.AsError(err).Code != "service_not_found" || pc.uploads != 0 {
		t.Fatalf("err=%v uploads=%d", err, pc.uploads)
	}
}

func TestCheckService(t *testing.T) {
	ok := policy.Service{Name: "web-1", Protocol: "HTTP", Port: 8000, PublicRoute: true}
	if err := checkService(ok); err != nil {
		t.Fatal(err)
	}
	for i, bad := range []policy.Service{
		{Name: "Web", Protocol: "HTTP", Port: 80},
		{Name: "-web", Protocol: "HTTP", Port: 80},
		{Name: "web", Protocol: "HTTP", Port: 0},
		{Name: "dns", Protocol: "UDP", Port: 53, PublicRoute: true},
	} {
		if err := checkService(bad); err == nil {
			t.Errorf("case %d (%+v) accepted", i, bad)
		}
	}
	if _, err := parseServiceProtocol("quic"); err == nil {
		t.Fatal("unknown protocol accepted")
	}
	if p, _ := parseServiceProtocol("tcp"); p != "TCP" {
		t.Fatal(strconv.Quote(p))
	}
}
