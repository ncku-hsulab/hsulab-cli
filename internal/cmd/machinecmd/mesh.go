//go:build connect2

package machinecmd

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

var meshMsg = i18n.Register("machinecmd.mesh", i18n.Catalog{
	"review":          {En: "Review Connect 2 access without signing", Zh: "檢視 Connect 2 連線權限，預設不簽署"},
	"sign":            {En: "Review, confirm and sign this version", Zh: "檢視後確認並簽署這一版"},
	"optout":          {En: "Remove grants for the owner's other machines from the proposed policy", Zh: "移除草案中給自己其他機器的授權"},
	"accounts":        {En: "Replace SSH logins for your other personal machines (repeat or comma-separate)", Zh: "設定自己其他個人機器可登入的 SSH 帳號，取代原清單。多個帳號可用逗號分隔或重複指定"},
	"clear":           {En: "Remove SSH logins for your other personal machines and keep network access", Zh: "移除自己其他個人機器的 SSH 登入權限，保留網路連線"},
	"owner_required":  {En: "SSH requires exactly one unrestricted grant for your personal machines with no device restriction.", Zh: "需要一筆且僅一筆給自己其他個人機器的全通授權，且不能限定裝置。"},
	"account_invalid": {En: "Specify each valid local SSH account once. To remove all accounts, use --clear-owner-ssh.", Zh: "請輸入有效且不重複的本機 SSH 帳號。要全部移除，請用 --clear-owner-ssh。"},
	"confirm":         {En: "Sign and submit these Connect 2 permissions?", Zh: "簽署並送出以上 Connect 2 權限？"},
	"terminal":        {En: "Use --sign in an interactive terminal to review the permissions.", Zh: "請在互動式終端機使用 --sign 檢視並確認權限。"},
	"invalid":         {En: "The draft does not match this machine or policy version. Nothing was signed.", Zh: "草案與機器或政策版本不符，未簽署。"},
	"again":           {En: "The policy changed. Review the new draft before signing again.", Zh: "政策已變更，請重新檢視草案再簽署。"},
	"key":             {En: "Machine key ID", Zh: "機器金鑰識別碼"},
	"owner":           {En: "Owner / enrolling user", Zh: "擁有者／加入者"},
	"grants":          {En: "Grants", Zh: "授權筆數"},
	"grant":           {En: "Grant", Zh: "授權"},
	"principal":       {En: "Recipient ID", Zh: "對象識別碼"},
	"period":          {En: "Validity", Zh: "有效期間"},
	"unexpected":      {En: "The server returned a different policy head. Check the machine before signing again.", Zh: "伺服器回報的版本或內容不符，請先確認機器狀態再重新簽署。"},
	"owner-machines":  {En: "My other personal machines", Zh: "我的其他個人機器"},
	"user":            {En: "User", Zh: "使用者"},
	"role":            {En: "Role", Zh: "角色"},
	"group":           {En: "Machine group", Zh: "機器群組"},
	"gateway":         {En: "Gateway", Zh: "閘道"},
	"web-terminal":    {En: "Web terminal", Zh: "網頁終端機"},
	"all":             {En: "All TCP/UDP ports and ping", Zh: "所有 TCP／UDP 連接埠與 ping"},
	"status":          {En: "Status only", Zh: "只能看狀態"},
	"no_ssh":          {En: "No SSH login", Zh: "無 SSH 登入權限"},
	"idle":            {En: "Expires after %d idle days", Zh: "閒置 %d 天失效"},
	"start":           {En: "From %s", Zh: "%s 起生效"},
	"end":             {En: "Until %s", Zh: "%s 到期"},
	"permanent":       {En: "No expiry", Zh: "不過期"},
	"submitted":       {En: "Signed and submitted version %d", Zh: "已簽署並送出第 %d 版"},
})

func registerMesh(parent *cobra.Command, f *cmdutil.Factory) {
	var sign, optOut, clearSSH bool
	var accounts []string
	var group meshGroupFlags
	var role meshRoleFlags
	var ingress meshIngressFlags
	cmd := &cobra.Command{
		Use: "mesh <machine>", Short: meshMsg.T("review"), Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			edit, err := group.parse()
			if err != nil {
				return err
			}
			roleEdit, err := role.parse()
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			api, err := newConnect(f)
			if err != nil {
				return err
			}
			id, err := resolveMachine(ctx, api, args[0])
			if err != nil {
				return err
			}
			named, err := resolveRole(ctx, api, &roleEdit)
			if err != nil {
				return err
			}
			m, err := getMachine(ctx, api, id)
			if err != nil {
				return err
			}
			doc, _, err := readMeshDraft(ctx, api, m, optOut)
			if err != nil {
				return err
			}
			if clearSSH || cmd.Flags().Changed("owner-ssh-account") {
				if err := editOwnerSSH(&doc, accounts, clearSSH); err != nil {
					return err
				}
			}
			if err := edit.apply(&doc, time.Now()); err != nil {
				return err
			}
			if err := roleEdit.apply(&doc, time.Now()); err != nil {
				return err
			}
			if err := ingress.apply(&doc, m, time.Now()); err != nil {
				return err
			}
			p, err := f.Printer()
			if err != nil {
				return err
			}
			if !sign {
				return printMeshDraft(p, doc, m, named)
			}
			if err := confirmMesh(ctx, f, doc, m, named); err != nil {
				return err
			}
			head, err := signMesh(ctx, f, api, id, doc)
			if err != nil {
				return err
			}
			return p.Print(head, func(t *output.Table) { t.Field(doc.Enrollment.Name, meshMsg.T("submitted", doc.Version)) })
		},
	}
	cmd.Flags().BoolVar(&sign, "sign", false, meshMsg.T("sign"))
	cmd.Flags().BoolVar(&optOut, "no-owner-access", false, meshMsg.T("optout"))
	cmd.Flags().StringArrayVar(&accounts, "owner-ssh-account", nil, meshMsg.T("accounts"))
	cmd.Flags().BoolVar(&clearSSH, "clear-owner-ssh", false, meshMsg.T("clear"))
	cmd.MarkFlagsMutuallyExclusive("no-owner-access", "owner-ssh-account", "clear-owner-ssh")
	group.register(cmd)
	role.register(cmd)
	ingress.register(cmd)
	parent.AddCommand(cmd)
}

// Never add a grant, widen a port range or turn a device-specific grant into
// an unrestricted one just to permit a login. Edit only after full validation.
func editOwnerSSH(doc *docs.Policy, accounts []string, clearSSH bool) error {
	var owner *docs.Grant
	for i := range doc.Grants {
		g := &doc.Grants[i]
		if g.Grantee.Type != "owner-machines" {
			continue
		}
		if owner != nil || !g.Ports.All || len(g.Ports.Ranges) != 0 || g.DeviceKey != "" || g.Grantee.ID != "" || g.Grantee.ChainRootKeyID != "" {
			return clierr.UsageError("%s", meshMsg.T("owner_required"))
		}
		owner = g
	}
	if owner == nil || doc.Enrollment == nil || doc.Enrollment.Kind != "PERSONAL" {
		return clierr.UsageError("%s", meshMsg.T("owner_required"))
	}
	if clearSSH != (len(accounts) == 0) {
		return clierr.UsageError("%s", meshMsg.T("account_invalid"))
	}
	var next []string
	seen := map[string]bool{}
	for _, arg := range accounts {
		for account := range strings.SplitSeq(arg, ",") {
			if !policy.ValidAccount(account) || seen[account] {
				return clierr.UsageError("%s", meshMsg.T("account_invalid"))
			}
			seen[account] = true
			next = append(next, account)
		}
	}
	owner.SSHAccounts = next
	return nil
}

// readMeshDraft reads the machine's next Mesh policy. review is true when signing it grants more than the
// caller's own edit: the machine has no Mesh policy yet, or the signed one names an outdated identity and
// counts for nothing until it is signed again.
func readMeshDraft(ctx context.Context, api *connectapi.ClientWithResponses, m *connectapi.MachineDetail, optOut bool) (doc docs.Policy, review bool, err error) {
	format := connectapi.Mesh
	resp, err := api.GetMachinePolicyDraftWithResponse(ctx, m.Id, &connectapi.GetMachinePolicyDraftParams{Format: &format})
	if err != nil {
		return docs.Policy{}, false, err
	}
	if resp.JSON200 == nil {
		return docs.Policy{}, false, apiError(resp.StatusCode(), resp.Body)
	}
	doc, err = meshDraft(m.Id, m, resp.JSON200, optOut)
	return doc, doc.Version == 1 || resp.JSON200.EnrollmentChanged != nil && *resp.JSON200.EnrollmentChanged, err
}

// Reject hidden fields, coercions and inconsistent identities before showing a draft.
// Preserve status-only grants and accounts unless the owner explicitly opts out.
func meshDraft(id connectapi.Id, m *connectapi.MachineDetail, d *connectapi.PolicyDraft, optOut bool) (docs.Policy, error) {
	invalid := &clierr.Error{Code: "mesh_draft_invalid", Exit: clierr.ExitInvalid, Message: meshMsg.T("invalid")}
	var doc docs.Policy
	raw, err := policy.DecodeBase64URL(d.Payload)
	if err != nil || policy.HashBase64URL(raw) != d.Challenge || json.Unmarshal(raw, &doc) != nil {
		return docs.Policy{}, invalid
	}
	canonical, err := jcs.Marshal(doc)
	if err != nil || !bytes.Equal(raw, canonical) || d.MachineId != id || m.Id != id || doc.Machine != id.String() || doc.Type != docs.PolicyType ||
		d.Version < 1 || doc.Version != uint64(d.Version) || doc.PrevHash != d.PrevHash || (doc.Version == 1) != (doc.PrevHash == "") || doc.Grants == nil {
		return docs.Policy{}, invalid
	}
	b := doc.Enrollment
	if b == nil || !validMachineName(b.Name) || b.Name != m.Name || b.Kind != string(m.Kind) || m.OwnerUserId == nil || b.Owner != m.OwnerUserId.String() ||
		b.KeyID == "" || b.KeyID != deref(m.MachineKeyId) || b.LeasedAddress.IsValid() {
		return docs.Policy{}, invalid
	}
	// A successor may be based on a previously salted policy. Its salt has
	// no bearing on the review and must never be reused for a new signature.
	doc.Salt = ""
	if optOut {
		doc.Grants = slices.DeleteFunc(doc.Grants, func(g docs.Grant) bool { return g.Grantee.Type == "owner-machines" })
	}
	return doc, nil
}

func meshAccess(g docs.Grant) string {
	if g.Ports.All {
		return meshMsg.T("all")
	}
	if len(g.Ports.Ranges) == 0 {
		return meshMsg.T("status")
	}
	var ports []string
	for _, r := range g.Ports.Ranges {
		port := r.Proto + " " + strconv.Itoa(int(r.From))
		if r.From != r.To {
			port += "-" + strconv.Itoa(int(r.To))
		}
		ports = append(ports, port)
	}
	return strings.Join(ports, ", ")
}

func printMeshDraft(p *output.Printer, doc docs.Policy, m *connectapi.MachineDetail, roles ...directoryRole) error {
	return p.Print(doc, func(t *output.Table) {
		b := doc.Enrollment
		// Use existing, matching directory labels for readability. The ID
		// from the actual signed grant remains visible even with a label.
		names := map[string]string{}
		for _, grant := range m.Grants {
			names[string(grant.Grantee.Type)+"/"+grant.Grantee.Id.String()] = deref(grant.GranteeName)
		}
		for _, role := range roles {
			names["role/"+role.ID] = role.Name
		}
		t.Field(msg.T("label_name"), b.Name+" ("+b.Kind+") · "+doc.Machine)
		t.Field(meshMsg.T("owner"), b.Owner)
		t.Field(meshMsg.T("key"), b.KeyID)
		t.Field(msg.T("label_policy"), strconv.FormatUint(doc.Version, 10)+" "+doc.PrevHash)
		t.Field(meshMsg.T("grants"), strconv.Itoa(len(doc.Grants)))
		for _, g := range doc.Grants {
			who := meshMsg.T(g.Grantee.Type)
			name := names[g.Grantee.Type+"/"+g.Grantee.ID]
			ssh := meshMsg.T("no_ssh")
			if len(g.SSHAccounts) > 0 {
				ssh = "SSH " + strings.Join(g.SSHAccounts, ", ")
			}
			t.Field(who, strings.TrimSpace(name+" "+meshAccess(g)+" · "+ssh))
			if g.Grantee.ID != "" {
				t.Field("  "+meshMsg.T("principal"), g.Grantee.ID)
			}
			dates := []string{meshMsg.T("start", g.StartsAt.UTC().Format(time.RFC3339))}
			if g.IdleExpiry > 0 {
				dates = append(dates, meshMsg.T("idle", g.IdleExpiry))
			}
			if g.ExpiresAt != nil {
				dates = append(dates, meshMsg.T("end", g.ExpiresAt.UTC().Format(time.RFC3339)))
			} else if g.IdleExpiry == 0 {
				dates = append(dates, meshMsg.T("permanent"))
			}
			t.Field("  "+meshMsg.T("period"), strings.Join(dates, " · "))
			t.Field("  "+meshMsg.T("grant"), g.ID)
			if g.Grantee.ChainRootKeyID != "" {
				t.Field("  chainRootKeyId", g.Grantee.ChainRootKeyID)
			}
			if g.DeviceKey != "" {
				t.Field("  deviceKey", g.DeviceKey)
			}
		}
	})
}

func confirmMesh(ctx context.Context, f *cmdutil.Factory, doc docs.Policy, m *connectapi.MachineDetail, roles ...directoryRole) error {
	if !f.IOStreams.CanPrompt() {
		return clierr.UsageError("%s", meshMsg.T("terminal"))
	}
	streams := *f.IOStreams
	streams.Out = streams.ErrOut
	review, err := output.New(&streams, output.Options{Format: "table"})
	if err != nil {
		return err
	}
	if err := printMeshDraft(review, doc, m, roles...); err != nil {
		return err
	}
	return cmdutil.ConfirmCtx(ctx, f.IOStreams, false, meshMsg.T("confirm"))
}

// Sign only after confirmation. The signature authenticates the commitment,
// while the server needs the complete canonical policy to advance its head.
func signMeshDraft(key *deviceKey, doc docs.Policy) (policy.Envelope, error) {
	var salt [32]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return policy.Envelope{}, err
	}
	doc.Salt = policy.EncodeBase64URL(salt[:])
	commitment, err := docs.CommitmentFor(doc)
	if err != nil {
		return policy.Envelope{}, err
	}
	raw, err := jcs.Marshal(doc)
	if err != nil {
		return policy.Envelope{}, err
	}
	env, err := key.Sign(commitment)
	if err != nil {
		return policy.Envelope{}, err
	}
	env.Payload = policy.EncodeBase64URL(raw)
	return env, nil
}

// joinMesh gives a machine that was just added its Mesh address, in the same step the person started. It signs only
// the defaults of adding a machine; a draft with anything more is left for `machine mesh --sign`.
func joinMesh(ctx context.Context, f *cmdutil.Factory, api *connectapi.ClientWithResponses, machine string) (bool, error) {
	id, err := parseID(machine)
	if err != nil {
		return false, err
	}
	m, err := getMachine(ctx, api, id)
	if err != nil {
		return false, err
	}
	doc, _, err := readMeshDraft(ctx, api, m, false)
	if err != nil || !joinsWithDefaults(doc) {
		return false, err
	}
	_, err = signMesh(ctx, f, api, id, doc)
	return err == nil, err
}

// signMesh uploads doc signed with this computer's device key, setting the key up first when needed.
func signMesh(ctx context.Context, f *cmdutil.Factory, api *connectapi.ClientWithResponses, id connectapi.Id, doc docs.Policy) (*connectapi.PolicyHead, error) {
	if err := ensureSigner(ctx, f); err != nil {
		return nil, err
	}
	key, err := enrollmentKey(f)
	if err != nil {
		return nil, err
	}
	return uploadMesh(ctx, api, key, id, doc)
}

// uploadMesh signs doc and makes it the machine's Mesh policy. It never retries: a successor may include
// changes that were never reviewed.
func uploadMesh(ctx context.Context, api *connectapi.ClientWithResponses, key *deviceKey, id connectapi.Id, doc docs.Policy) (*connectapi.PolicyHead, error) {
	_, chains, err := chainProof(ctx, api)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	env, err := signMeshDraft(key, doc)
	if err != nil {
		return nil, err
	}
	env.Chains = chains
	raw, err := env.Canonical()
	if err != nil {
		return nil, err
	}
	resp, err := api.UploadMachinePolicyWithBodyWithResponse(ctx, id, "application/json", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode() == http.StatusConflict {
		e := clierr.AsError(apiError(resp.StatusCode(), resp.Body))
		e.Hint = meshMsg.T("again")
		return nil, e
	}
	if resp.JSON201 == nil {
		return nil, explainSignRefused(apiError(resp.StatusCode(), resp.Body))
	}
	head := resp.JSON201
	payload, err := policy.DecodeBase64URL(env.Payload)
	if err != nil || head.MachineId != id || head.Version < 1 || uint64(head.Version) != doc.Version || head.HeadHash != policy.HashBase64URL(payload) {
		return nil, &clierr.Error{Exit: clierr.ExitError, Code: "mesh_head_mismatch", Message: meshMsg.T("unexpected")}
	}
	return head, nil
}
