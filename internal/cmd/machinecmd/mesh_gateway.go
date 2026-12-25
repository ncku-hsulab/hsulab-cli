//go:build connect2

package machinecmd

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

var gatewayMsg = i18n.Register("machinecmd.mesh.gateway", i18n.Catalog{
	"ssh_port":    {En: "Port 22 is reserved for SSH and can't have a URL.", Zh: "連接埠 22 保留給 SSH，不能使用網址。"},
	"review":      {En: "The URL needs %s's Connect 2 permissions signed. That allows everything below, not only TCP %d:", Zh: "網址需要先簽署 %s 的 Connect 2 權限。簽署後會允許以下全部項目，不只 TCP %d："},
	"unattended":  {En: "%s's Connect 2 permissions must be reviewed and signed by a person first", Zh: "%s 的 Connect 2 權限要先由本人檢視並簽署"},
	"review_hint": {En: "In a terminal, run hsulab connect machine mesh %s --sign, then try again", Zh: "請在終端機執行 hsulab connect machine mesh %s --sign，再重試一次"},
	"owner_only":  {En: "Only %s can allow the gateway to reach %s", Zh: "只有 %s 能允許閘道連到 %s"},
	"owner":       {En: "its owner", Zh: "機器擁有者"},
	"admin":       {En: "a lab administrator", Zh: "實驗室管理員"},
	"ask_hint":    {En: "Ask them to publish it, or use --via direct", Zh: "請對方發布，或改用 --via direct"},
})

// planGateway decides how the gateway gets to reach port on m, without changing anything. It returns nil
// when the Mesh policy already allows it, else the step that signs it once the service is public. Adding
// one port to a Mesh policy in force needs no question. When signing would grant more than that, the
// whole document is shown and confirmed here, and the step signs exactly what was shown.
func planGateway(ctx context.Context, f *cmdutil.Factory, api *connectapi.ClientWithResponses, signer signerKey, m *connectapi.MachineDetail, port int) (func(context.Context) error, error) {
	if port == clientstream.SSHPort {
		return nil, clierr.UsageError("%s", gatewayMsg.T("ssh_port"))
	}
	next, err := readMeshDraft(ctx, api, m, false)
	if err != nil {
		return nil, explainNotSigner(err, m)
	}
	added, err := addGatewayPort(&next.Policy, uint16(port), time.Now()) // #nosec G115 -- the caller checked the port range.
	if err != nil {
		return nil, err
	}
	if !next.needsReview() {
		if !added {
			return nil, nil
		}
		return func(ctx context.Context) error {
			_, err := editMesh(ctx, api, signer, m, func(doc *docs.Policy) (bool, error) {
				return addGatewayPort(doc, uint16(port), time.Now()) // #nosec G115 -- as above.
			})
			return err
		}, nil
	}
	if !f.IOStreams.CanPrompt() {
		return nil, reviewNeeded(m)
	}
	key, err := signer(ctx)
	if err != nil {
		return nil, err
	}
	cmdutil.Status(f.IOStreams, "%s", gatewayMsg.T("review", m.Name, port))
	if err := confirmMesh(ctx, f, next.Policy, m); err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		_, err := uploadMesh(ctx, api, key, m.Id, next.Policy)
		return err
	}, nil
}

// withdrawGateway takes port out of the gateway grant and reports whether it signed that. It keeps the port
// while a public service other than service uses it, and leaves a Mesh policy that is not in force alone.
func withdrawGateway(ctx context.Context, api *connectapi.ClientWithResponses, signer signerKey, m *connectapi.MachineDetail, service string, port int) (bool, error) {
	if slices.ContainsFunc(m.Services, func(s connectapi.ServiceView) bool {
		return s.Name != service && s.Port == port && publicHTTP(m, s)
	}) {
		return false, nil
	}
	removed, err := editMesh(ctx, api, signer, m, func(doc *docs.Policy) (bool, error) {
		return removeGatewayPort(doc, uint16(port), time.Now()) // #nosec G115 -- a port PublishService accepted.
	})
	if errors.Is(err, errMeshReview) {
		return false, nil
	}
	return removed, err
}

// errMeshReview: the next Mesh policy needs a person to review it.
var errMeshReview = errors.New("the Mesh policy needs a review")

func reviewNeeded(m *connectapi.MachineDetail) error {
	return &clierr.Error{
		Exit: clierr.ExitInvalid, Code: "mesh_signature_required", Err: errMeshReview,
		Message: gatewayMsg.T("unattended", m.Name), Hint: gatewayMsg.T("review_hint", m.Name),
	}
}

// editMesh signs one edit on top of the Mesh policy in force; edit reports whether it changed anything.
// When another version lands first (409) it applies the edit to that one, once.
func editMesh(ctx context.Context, api *connectapi.ClientWithResponses, signer signerKey, m *connectapi.MachineDetail, edit func(*docs.Policy) (bool, error)) (bool, error) {
	var lastErr error
	for range 2 {
		next, err := readMeshDraft(ctx, api, m, false)
		if err != nil {
			return false, explainNotSigner(err, m)
		}
		if next.needsReview() {
			return false, reviewNeeded(m)
		}
		if changed, err := edit(&next.Policy); err != nil || !changed {
			return false, err
		}
		key, err := signer(ctx)
		if err != nil {
			return false, err
		}
		if _, lastErr = uploadMesh(ctx, api, key, m.Id, next.Policy); lastErr == nil {
			return true, nil
		}
		if clierr.AsError(lastErr).Exit != clierr.ExitConflict {
			break
		}
	}
	return false, lastErr
}

// explainNotSigner says who can sign when Connect answers that the caller cannot.
func explainNotSigner(err error, m *connectapi.MachineDetail) error {
	e := clierr.AsError(err)
	if e.Code != "not_a_signer" {
		return err
	}
	who := gatewayMsg.T("admin")
	if m.Kind == connectapi.MachineDetailKindPERSONAL {
		if who = deref(m.OwnerName); who == "" {
			who = gatewayMsg.T("owner")
		}
	}
	e.Message, e.Hint = gatewayMsg.T("owner_only", who, m.Name), gatewayMsg.T("ask_hint")
	return e
}

func gatewayRange(port uint16) docs.Range { return docs.Range{Proto: "TCP", From: port, To: port} }

func gatewayGrant(doc *docs.Policy) *docs.Grant {
	i := slices.IndexFunc(doc.Grants, func(g docs.Grant) bool { return g.Grantee.Type == "gateway" })
	if i < 0 {
		return nil
	}
	return &doc.Grants[i]
}

// addGatewayPort lets the gateway reach port too and reports whether doc changed. Every other port and grant stays.
func addGatewayPort(doc *docs.Policy, port uint16, now time.Time) (bool, error) {
	var ports []docs.Range
	if g := gatewayGrant(doc); g != nil {
		if slices.Contains(g.Ports.Ranges, gatewayRange(port)) && policy.GrantActive(g.ExpiresAt, now) {
			return false, nil
		}
		ports = slices.Clone(g.Ports.Ranges)
	}
	return true, replaceIngress(doc, "gateway", append(ports, gatewayRange(port)), nil, now)
}

// removeGatewayPort undoes addGatewayPort; the grant goes with its last port.
func removeGatewayPort(doc *docs.Policy, port uint16, now time.Time) (bool, error) {
	g := gatewayGrant(doc)
	if g == nil || !slices.Contains(g.Ports.Ranges, gatewayRange(port)) {
		return false, nil
	}
	rest := slices.DeleteFunc(slices.Clone(g.Ports.Ranges), func(r docs.Range) bool { return r == gatewayRange(port) })
	return true, replaceIngress(doc, "gateway", rest, nil, now)
}
