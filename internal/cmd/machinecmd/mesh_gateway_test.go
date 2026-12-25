//go:build connect2

package machinecmd

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// gatewayConnect is Connect for one machine with both signed policies. Like the server, it drops gateway
// ports without a public HTTP service from drafts and refuses to store them.
type gatewayConnect struct {
	*policyConnect
	machine  connectapi.MachineDetail
	mesh     *docs.Policy
	head     string
	versions uint64
	// changed marks the signed Mesh policy as naming an outdated identity.
	changed bool
	// revoked marks the signed Mesh policy as signed by a revoked key.
	revoked bool
	// draftCode and uploadCode refuse Mesh requests with that code.
	draftCode, uploadCode string
	// conflictMesh answers the next Mesh upload with 409.
	conflictMesh bool
}

func (g *gatewayConnect) services() []connectapi.ServiceView {
	doc, err := g.store.Policy()
	if err != nil {
		g.t.Fatal(err)
	}
	out := []connectapi.ServiceView{}
	for _, s := range doc.Services {
		v := connectapi.ServiceView{Name: s.Name, Port: s.Port, Protocol: connectapi.ServiceViewProtocol(s.Protocol), PublicRoute: s.PublicRoute}
		for _, old := range g.machine.Services {
			if old.Name == s.Name {
				v.Routes = old.Routes
			}
		}
		out = append(out, v)
	}
	return out
}

func (g *gatewayConnect) public(port uint16) bool {
	return slices.ContainsFunc(g.services(), func(s connectapi.ServiceView) bool {
		return s.PublicRoute && s.Protocol == "HTTP" && s.Port == int(port)
	})
}

func (g *gatewayConnect) draft() docs.Policy {
	doc := docs.Policy{
		Type: docs.PolicyType, Machine: g.machine.Id.String(), Version: g.versions + 1, PrevHash: g.head,
		Enrollment: &docs.Enrollment{KeyID: *g.machine.MachineKeyId, Kind: string(g.machine.Kind), Owner: g.machine.OwnerUserId.String(), Name: g.machine.Name},
		Grants:     []docs.Grant{docs.DefaultGrant("mine", docs.Grantee{Type: "owner-machines"}, docs.Ports{}, time.Unix(1800000000, 0))},
	}
	if g.mesh != nil {
		doc.Grants = []docs.Grant{}
		for _, grant := range g.mesh.Grants {
			if grant.Grantee.Type == "gateway" {
				grant.Ports.Ranges = slices.DeleteFunc(slices.Clone(grant.Ports.Ranges), func(r docs.Range) bool { return !g.public(r.From) })
				if len(grant.Ports.Ranges) == 0 {
					continue
				}
			}
			doc.Grants = append(doc.Grants, grant)
		}
	}
	return doc
}

func (g *gatewayConnect) handler() http.Handler {
	base := g.policyConnect.handler()
	refuse := func(w http.ResponseWriter, status int, code string) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"code":"`+code+`"}`)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/machines/"+testMachineID):
			g.machine.Services = g.services()
			_ = json.NewEncoder(w).Encode(g.machine)
		case r.URL.Query().Get("format") == "mesh":
			if g.draftCode != "" {
				refuse(w, http.StatusForbidden, g.draftCode)
				return
			}
			raw, err := jcs.Marshal(g.draft())
			if err != nil {
				g.t.Error(err)
			}
			_ = json.NewEncoder(w).Encode(connectapi.PolicyDraft{
				MachineId: g.machine.Id, Version: int(g.versions + 1), PrevHash: g.head, EnrollmentChanged: &g.changed, SignerRevoked: &g.revoked,
				Payload: policy.EncodeBase64URL(raw), Challenge: policy.HashBase64URL(raw), Signers: []connectapi.SignerChain{},
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/policy"):
			body, _ := io.ReadAll(r.Body)
			env, err := policy.DecodeEnvelope(body)
			if err != nil {
				g.t.Error(err)
			}
			payload, _ := policy.DecodeBase64URL(env.Payload)
			var doc docs.Policy
			if json.Unmarshal(payload, &doc) != nil || doc.Type != docs.PolicyType {
				r.Body = io.NopCloser(strings.NewReader(string(body)))
				base.ServeHTTP(w, r)
				return
			}
			switch {
			case g.conflictMesh:
				g.conflictMesh = false
				refuse(w, http.StatusConflict, "mesh_head_changed")
				return
			case g.uploadCode != "":
				refuse(w, http.StatusUnprocessableEntity, g.uploadCode)
				return
			}
			for _, port := range gatewayPorts(&doc) {
				if !g.public(port) {
					refuse(w, http.StatusUnprocessableEntity, "mesh_policy_invalid")
					return
				}
			}
			g.mesh, g.versions, g.head, g.changed, g.revoked = &doc, doc.Version, policy.HashBase64URL(payload), false, false
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(connectapi.PolicyHead{MachineId: g.machine.Id, Version: int(doc.Version), HeadHash: g.head})
		default:
			base.ServeHTTP(w, r)
		}
	})
}

func gatewayPorts(doc *docs.Policy) []uint16 {
	var out []uint16
	if doc != nil {
		if g := gatewayGrant(doc); g != nil {
			for _, r := range g.Ports.Ranges {
				out = append(out, r.From)
			}
		}
	}
	return out
}

type gatewayRun struct {
	*gatewayConnect
	t      *testing.T
	f      *cmdutil.Factory
	api    *connectapi.ClientWithResponses
	key    *deviceKey
	in     io.StringWriter
	stdout interface{ Len() int }
	stderr interface{ String() string }
}

func newGatewayRun(t *testing.T, services ...policy.Service) *gatewayRun {
	t.Helper()
	pc, legacy, key := enrolledStore(t)
	id := uuid.MustParse(testMachineID)
	if len(services) > 0 {
		if _, _, err := editServices(t.Context(), legacy, key, id, func([]policy.Service) ([]policy.Service, error) { return services, nil }); err != nil {
			t.Fatal(err)
		}
	}
	owner, keyID, name := uuid.New(), "test-key", "Alice"
	g := &gatewayConnect{policyConnect: pc, machine: connectapi.MachineDetail{Id: id, Name: "gpu1", Kind: "PERSONAL", MachineKeyId: &keyID, OwnerUserId: &owner, OwnerName: &name}}
	srv := httptest.NewServer(g.handler())
	t.Cleanup(srv.Close)
	api, err := connectapi.NewClientWithResponses(srv.URL + "/api/v1")
	if err != nil {
		t.Fatal(err)
	}
	streams, in, out, errOut := iostreams.Test()
	return &gatewayRun{gatewayConnect: g, t: t, f: &cmdutil.Factory{IOStreams: streams}, api: api, key: key, in: in, stdout: out, stderr: errOut}
}

// joined gives the machine a Mesh policy in force with the owner grant, a shared grant and gateway ports.
func (g *gatewayRun) joined(ports ...uint16) {
	doc := g.draft()
	shared := docs.DefaultGrant("shared", docs.Grantee{Type: "role", ID: "readers"}, docs.Ports{Ranges: []docs.Range{gatewayRange(9000)}}, time.Unix(1800000000, 0))
	doc.Grants = append(doc.Grants, shared)
	for _, p := range ports {
		if _, err := addGatewayPort(&doc, p, time.Now()); err != nil {
			g.t.Fatal(err)
		}
	}
	g.mesh, g.versions, g.head = &doc, 1, "head"
}

func (g *gatewayRun) signer(context.Context) (*deviceKey, error) { return g.key, nil }

func (g *gatewayRun) publish(port int) (PublicService, error) {
	return publishService(g.t.Context(), g.f, g.api, g.signer, g.machine.Id, port)
}

func (g *gatewayRun) unpublish(p PublicService) {
	g.t.Helper()
	if err := p.unpublish(g.t.Context(), g.f, g.api, g.signer, g.machine.Id, "own.example"); err != nil {
		g.t.Fatal(err)
	}
}

func (g *gatewayRun) wantPorts(want ...uint16) {
	g.t.Helper()
	if got := gatewayPorts(g.mesh); !slices.Equal(got, want) {
		g.t.Fatalf("gateway ports %v, want %v", got, want)
	}
}

func web(name string, port int, public bool) policy.Service {
	return policy.Service{Name: name, Protocol: "HTTP", Port: port, PublicRoute: public}
}

func TestMeshGatewayPublishKeepsOtherAccess(t *testing.T) {
	g := newGatewayRun(t, web("web", 8000, true))
	g.joined(8000)
	before := slices.Clone(g.mesh.Grants)
	g.conflictMesh = true
	p, err := g.publish(8888)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Created || !p.GatewayAdded || p.Service != "expose-8888" || p.Version == 0 {
		t.Fatalf("published %+v", p)
	}
	g.wantPorts(8000, 8888)
	if !reflect.DeepEqual(g.mesh.Grants[:2], before[:2]) || g.mesh.Grants[2].ID != before[2].ID || len(g.mesh.Grants) != 3 {
		t.Fatal("other grants changed")
	}
	if lines := g.stderr.String(); strings.Count(lines, "\n") != 1 || !strings.Contains(lines, "8888") || g.stdout.Len() != 0 {
		t.Fatalf("want one line on stderr: %q", lines)
	}
	// Both documents are in place: nothing is signed again.
	version, uploads := g.versions, g.uploads
	if again, err := g.publish(8888); err != nil || again.GatewayAdded || again.Version != 0 || g.versions != version || g.uploads != uploads {
		t.Fatalf("signed again: %+v %v", again, err)
	}
	g.unpublish(p)
	g.wantPorts(8000)
	if g.public(8888) || !g.public(8000) {
		t.Fatal("the wrong service was closed")
	}
}

func TestMeshGatewayAlreadyPublicService(t *testing.T) {
	g := newGatewayRun(t, web("web", 8000, true))
	g.joined()
	p, err := g.publish(8000)
	if err != nil || p.Version != 0 || p.Created || p.Opened || !p.GatewayAdded {
		t.Fatalf("%+v %v", p, err)
	}
	g.wantPorts(8000)
	// Another URL uses the service: keep the port.
	routes := []connectapi.ServiceView{{Name: "web"}}
	if err := json.Unmarshal([]byte(`[{"name":"web","routes":[{"host":"other.example"}]}]`), &routes); err != nil {
		t.Fatal(err)
	}
	g.machine.Services = routes
	g.unpublish(p)
	g.wantPorts(8000)
	g.machine.Services = nil
	g.unpublish(p)
	g.wantPorts()
	if !g.public(8000) {
		t.Fatal("a service that was public before must stay public")
	}
}

func TestMeshGatewayKeepsPortOfAnotherPublicService(t *testing.T) {
	g := newGatewayRun(t, web("expose-8000", 8000, true), web("web", 8000, true))
	g.joined(8000)
	g.unpublish(PublicService{Service: "expose-8000", Port: 8000, Created: true})
	g.wantPorts(8000)
}

// The gateway serves HTTP services only, so a TCP service on the port is left as it is.
func TestMeshGatewayIgnoresTCPService(t *testing.T) {
	g := newGatewayRun(t, policy.Service{Name: "raw", Protocol: "TCP", Port: 8000})
	g.joined()
	p, err := g.publish(8000)
	if err != nil || p.Service != "expose-8000" {
		t.Fatalf("%+v %v", p, err)
	}
	g.wantPorts(8000)
	if s := g.services(); len(s) != 2 || s[0].PublicRoute {
		t.Fatalf("services %+v", s)
	}
	if _, err := g.publish(22); clierr.AsError(err).Exit != clierr.ExitUsage {
		t.Fatalf("port 22 accepted: %v", err)
	}
}

func TestMeshGatewayFirstPolicyIsReviewed(t *testing.T) {
	for name, setup := range map[string]func(*gatewayRun){
		"no policy":        func(*gatewayRun) {},
		"outdated machine": func(g *gatewayRun) { g.joined(); g.changed = true },
		"revoked signer":   func(g *gatewayRun) { g.joined(); g.revoked = true },
	} {
		t.Run(name, func(t *testing.T) {
			g := newGatewayRun(t)
			setup(g)
			version, uploads := g.versions, g.uploads
			unchanged := func() {
				t.Helper()
				if g.versions != version || g.uploads != uploads {
					t.Fatal("something was signed")
				}
			}
			_, err := g.publish(8888)
			if e := clierr.AsError(err); e.Code != "mesh_signature_required" || !strings.Contains(e.Hint, "hsulab connect machine mesh gpu1 --sign") {
				t.Fatalf("unattended: %v", err)
			}
			unchanged()
			t.Setenv("CI", "")
			g.f.IOStreams.SetTTY(true)
			_, _ = g.in.WriteString("n\n")
			if _, err := g.publish(8888); err == nil {
				t.Fatal("declined review went on")
			}
			unchanged()
			if review := g.stderr.String(); !strings.Contains(review, meshMsg.T("owner-machines")) || !strings.Contains(review, "TCP 8888") {
				t.Fatalf("review:\n%s", review)
			}
			// A prompt reads ahead, so the second answer comes on new streams.
			streams, in, _, _ := iostreams.Test()
			streams.SetTTY(true)
			g.f.IOStreams = streams
			_, _ = in.WriteString("y\n")
			if p, err := g.publish(8888); err != nil || !p.GatewayAdded {
				t.Fatalf("%+v %v", p, err)
			}
			g.wantPorts(8888)
		})
	}
}

// Rules a revoked key signed may hold what a thief added (PROTOCOL.md 12.35). No unattended command signs them again,
// not even to take a port away or because the port is already in them.
func TestMeshRevokedSignerIsNeverSignedUnseen(t *testing.T) {
	g := newGatewayRun(t)
	g.joined()
	if _, err := g.publish(8888); err != nil {
		t.Fatal(err)
	}
	g.revoked = true
	uploads := g.uploads
	nothingSigned := func(command string) {
		t.Helper()
		if g.uploads != uploads {
			t.Fatal("signed by", command)
		}
	}
	if _, err := g.publish(8888); clierr.AsError(err).Code != "mesh_signature_required" {
		t.Fatal("a closed machine counts as reachable", err)
	}
	nothingSigned("publish")
	if signed, err := withdrawGateway(t.Context(), g.api, g.signer, &g.machine, "expose-8888", 8888); signed || err != nil {
		t.Fatal("the port was withdrawn unseen", err)
	}
	nothingSigned("withdraw")
	g.mesh, g.versions, g.head = nil, 0, ""
	if joined, err := joinMesh(t.Context(), g.f, g.api, testMachineID); joined || err != nil {
		t.Fatal("the first rules were signed unseen", err)
	}
	nothingSigned("join")
}

// A refused Mesh policy leaves no public service behind.
func TestMeshGatewayFailureTakesServiceBack(t *testing.T) {
	g := newGatewayRun(t)
	g.joined()
	g.uploadCode = "mesh_policy_invalid"
	if _, err := g.publish(8888); clierr.AsError(err).Code != "mesh_policy_invalid" {
		t.Fatal(err)
	}
	if len(g.services()) != 0 {
		t.Fatalf("services left: %+v", g.services())
	}
}

// A route already waiting on a closed service must not keep it open after a failed publish.
func TestMeshGatewayFailureClosesReopenedService(t *testing.T) {
	for _, name := range []string{"web", "expose-8000"} {
		g := newGatewayRun(t, web(name, 8000, false))
		g.joined()
		if err := json.Unmarshal([]byte(`[{"name":"`+name+`","routes":[{"host":"waiting.example"}]}]`), &g.machine.Services); err != nil {
			t.Fatal(err)
		}
		g.uploadCode = "mesh_policy_invalid"
		if _, err := g.publish(8000); clierr.AsError(err).Code != "mesh_policy_invalid" {
			t.Fatal(err)
		}
		if s := g.services(); len(s) != 1 || s[0].Name != name || s[0].PublicRoute {
			t.Fatalf("%s: services %+v", name, s)
		}
	}
}

func TestMeshGatewayNotSigner(t *testing.T) {
	g := newGatewayRun(t)
	g.draftCode = "not_a_signer"
	uploads := g.uploads
	_, err := g.publish(8888)
	if e := clierr.AsError(err); e.Code != "not_a_signer" || e.Exit != clierr.ExitForbidden || !strings.Contains(e.Message, "Alice") {
		t.Fatal(err)
	}
	g.machine.Kind = "LAB"
	if _, err := g.publish(8888); !strings.Contains(clierr.AsError(err).Message, gatewayMsg.T("admin")) {
		t.Fatal(err)
	}
	if g.uploads != uploads {
		t.Fatal("signed without the right to")
	}
}

func TestMeshIngressAddPort(t *testing.T) {
	m, doc := meshReviewFixture()
	m.Services = []connectapi.ServiceView{
		{Name: "web", Port: 8080, Protocol: "HTTP", PublicRoute: true},
		{Name: "docs", Port: 8443, Protocol: "HTTP", PublicRoute: true},
		{Name: "internal", Port: 8081, Protocol: "HTTP"},
	}
	now := time.Unix(1800000000, 0)
	for _, port := range []string{"8080", "8443", "8443"} {
		if err := (meshIngressFlags{addPorts: []string{port}}).apply(&doc, m, now); err != nil {
			t.Fatal(err)
		}
	}
	if got := gatewayPorts(&doc); !slices.Equal(got, []uint16{8080, 8443}) {
		t.Fatalf("ports %v", got)
	}
	for _, port := range []string{"8081", "22", "9", "x"} {
		if err := (meshIngressFlags{addPorts: []string{port}}).apply(&doc, m, now); err == nil {
			t.Fatalf("accepted port %s", port)
		}
	}
}
