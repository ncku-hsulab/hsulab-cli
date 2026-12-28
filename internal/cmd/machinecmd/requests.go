package machinecmd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/wordlist"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// `hsulab connect machine requests`: list access requests, approve one with this computer's device key, or deny it.
// Approval adds exactly the grant the request describes to the machine's signed policy (PROTOCOL.md 12.1,
// S6): the grantee is the requester's user with the chain root they pinned, the grant is bound to the device
// key the request names, and the expiry is the requested duration from now (or none when permanent). The
// machine checks the grant against its pinned keys; Connect only stores the document.

func newRequestsCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "requests",
		Short: "Review, approve or deny access requests to your machines",
		Long: `Access requests are asked by people who want SSH, forwards or VIEW on a machine you own (or, for a lab
machine, that an administrator or a signer may decide). ` + "`approve`" + ` shows the request and the grant it
would add, asks to confirm, then signs the next policy version with this computer's device key and uploads it.
` + "`deny`" + ` only records the answer.`,
	}
	cmd.AddCommand(newRequestsListCmd(f), newRequestsApproveCmd(f), newRequestsDenyCmd(f))
	return cmd
}

// accessRequestRow is the printed shape of one request.
type accessRequestRow struct {
	ReviewURL   string   `json:"reviewUrl,omitempty"`
	ID          string   `json:"id"`
	Machine     string   `json:"machine"`
	Requester   string   `json:"requester"`
	Device      string   `json:"device"`
	DeviceWords string   `json:"deviceWords"`
	Permissions []string `json:"permissions"`
	Accounts    []string `json:"sshAccounts"`
	Until       string   `json:"until"`
	Status      string   `json:"status"`
}

// requestExtra holds the requester's host when the server sends one. The contract does not define it yet
// (PROTOCOL.md 12.1a), so it is read from the same response body and matched to the request by ID; without it
// the approval review shows no host line.
type requestExtra struct {
	Host *struct {
		Hostname string `json:"hostname"`
		OS       string `json:"os"`
		SourceIP string `json:"sourceIp"`
	} `json:"requesterHost"`
}

// requestItem is one access request with its extra fields.
type requestItem struct {
	connectapi.AccessRequest
	extra requestExtra
}

// decodeRequestExtras reads the extra fields of every item by request ID. A body it cannot read yields no
// extras, so the approval refuses rather than guess.
func decodeRequestExtras(body []byte) map[string]requestExtra {
	var page struct {
		Items []struct {
			ID string `json:"id"`
			requestExtra
		} `json:"items"`
	}
	out := map[string]requestExtra{}
	if err := json.Unmarshal(body, &page); err != nil {
		return out
	}
	for _, it := range page.Items {
		out[it.ID] = it.requestExtra
	}
	return out
}

func newRequestsListCmd(f *cmdutil.Factory) *cobra.Command {
	var outgoing bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List access requests you can decide (or, with --outgoing, the ones you made)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			items, err := listAccessRequests(cmd.Context(), f, outgoing)
			if err != nil {
				return err
			}
			now := time.Now()
			rows := make([]accessRequestRow, 0, len(items))
			for _, it := range items {
				row := requestRow(it, now)
				if !outgoing && it.Status == connectapi.AccessRequestStatusPENDING && slices.Contains(it.Permissions, connectapi.AccessRequestPermissionsSSH) {
					cfg, err := f.Config()
					if err != nil {
						return err
					}
					row.ReviewURL = requestURL(cfg.PortalURL(), row.ID)
				}
				rows = append(rows, row)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(rows, func(t *output.Table) {
				t.Header("ID", msg.T("col_machine"), msg.T("col_requester"), msg.T("col_permissions"), msg.T("col_accounts"), msg.T("col_until"), msg.T("col_status"))
				for _, r := range rows {
					t.Row(r.ID, r.Machine, r.Requester, strings.Join(r.Permissions, ","), strings.Join(r.Accounts, ","), r.Until, strings.TrimSpace(r.Status+" "+r.ReviewURL))
				}
			})
		},
	}
	cmd.Flags().BoolVar(&outgoing, "outgoing", false, "list the requests you made instead")
	return cmd
}

func listAccessRequests(ctx context.Context, f *cmdutil.Factory, outgoing bool) ([]requestItem, error) {
	api, err := newConnect(f)
	if err != nil {
		return nil, err
	}
	role := connectapi.ListAccessRequestsParamsRole("incoming")
	if outgoing {
		role = "outgoing"
	}
	resp, err := api.ListAccessRequestsWithResponse(ctx, &connectapi.ListAccessRequestsParams{Role: role})
	if err != nil {
		return nil, err
	}
	if resp.JSON200 == nil {
		return nil, apiError(resp.StatusCode(), resp.Body)
	}
	extras := decodeRequestExtras(resp.Body)
	items := make([]requestItem, 0, len(resp.JSON200.Items))
	for _, it := range resp.JSON200.Items {
		items = append(items, requestItem{AccessRequest: it, extra: extras[it.Id.String()]})
	}
	return items, nil
}

func requestRow(r requestItem, now time.Time) accessRequestRow {
	row := accessRequestRow{
		ID: r.Id.String(), Machine: ptrText(r.MachineName), Requester: ptrText(r.RequesterName),
		Permissions: make([]string, 0, len(r.Permissions)), Accounts: r.SshAccounts, Status: string(r.Status),
		Until: requestUntil(r, now),
	}
	if row.Machine == "" {
		row.Machine = r.MachineId.String()
	}
	if row.Requester == "" {
		row.Requester = r.RequesterUserId.String()
	}
	if r.RequesterDevice != nil {
		row.Device = r.RequesterDevice.Label
		row.DeviceWords = r.RequesterDevice.Words
	}
	for _, p := range r.Permissions {
		row.Permissions = append(row.Permissions, string(p))
	}
	if row.Accounts == nil {
		row.Accounts = []string{}
	}
	return row
}

func ptrText(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// requestUntil is the end of an approved grant as the server reports it. A pending request shows the duration it
// asks for, counted from now.
func requestUntil(r requestItem, now time.Time) string {
	if r.Status == connectapi.AccessRequestStatusAPPROVED {
		if r.GrantEndsAt != nil {
			return r.GrantEndsAt.Local().Format("2006-01-02 15:04")
		}
		if r.DurationSec == nil {
			return msg.T("permanent")
		}
		return "—"
	}
	return untilText(r.DurationSec, now)
}

// untilText describes the grant's end: a fixed time for a timed request, "permanent" for a permanent one.
func untilText(durationSec *int, now time.Time) string {
	if durationSec == nil {
		return msg.T("permanent")
	}
	return now.Add(time.Duration(*durationSec) * time.Second).Local().Format("2006-01-02 15:04")
}

// findIncomingRequest returns the request with the given ID among the requests the caller may decide.
func findIncomingRequest(ctx context.Context, f *cmdutil.Factory, id string) (requestItem, error) {
	items, err := listAccessRequests(ctx, f, false)
	if err != nil {
		return requestItem{}, err
	}
	for _, it := range items {
		if it.Id.String() == id {
			return it, nil
		}
	}
	return requestItem{}, &clierr.Error{Exit: clierr.ExitNotFound, Code: "request_not_found", Message: msg.T("request_not_yours", id)}
}

func newRequestsApproveCmd(f *cmdutil.Factory) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "approve <request-id>",
		Short: "Approve an access request: review the grant, then sign and upload the policy",
		Long: `Shows who asks, the machine, the permissions, the SSH accounts and the end of the grant, and the grant
words to compare with the requester's screen. After you confirm, the next policy version is signed with this
computer's device key (it must be a signer of the machine) and uploaded. Connect rejects anything that does not
add exactly the requested grant. A request for SSH is approved in Portal: the command prints its page.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			req, err := findIncomingRequest(ctx, f, args[0])
			if err != nil {
				return err
			}
			if req.Status != connectapi.AccessRequestStatusPENDING {
				return clierr.UsageError("%s", msg.T("request_not_pending", args[0], string(req.Status)))
			}
			if slices.Contains(req.Permissions, connectapi.AccessRequestPermissionsSSH) {
				cfg, err := f.Config()
				if err != nil {
					return err
				}
				return &clierr.Error{Exit: clierr.ExitInvalid, Code: "request_needs_share", Message: msg.T("request_needs_share", requestURL(cfg.PortalURL(), args[0]))}
			}
			deviceKeyID, deviceWords, err := requesterDeviceKey(req)
			if err != nil {
				return err
			}
			if req.RequesterChainRootKeyId == nil {
				return &clierr.Error{Exit: clierr.ExitInvalid, Code: "requester_chain_missing", Message: msg.T("requester_no_chain")}
			}
			key, err := enrollmentKey(f)
			if err != nil {
				return err
			}
			api, err := newConnect(f)
			if err != nil {
				return err
			}
			grant := buildRequestGrant(req.AccessRequest, deviceKeyID, time.Now())
			words, err := grantWords(grant)
			if err != nil {
				return err
			}
			review := requestReview(req, grant, words, deviceWords)
			_, _ = fmt.Fprintln(f.IOStreams.ErrOut, review)
			if err := cmdutil.Confirm(f.IOStreams, yes, msg.T("confirm_approve", ptrText(req.RequesterName), ptrText(req.MachineName))); err != nil {
				return err
			}
			canon, version, err := signRequestPolicy(ctx, api, key, req.AccessRequest, grant)
			if err != nil {
				return err
			}
			body, err := json.Marshal(map[string]json.RawMessage{"policy": canon})
			if err != nil {
				return err
			}
			resp, err := api.ApproveAccessRequestWithBodyWithResponse(ctx, req.Id, "application/json", bytes.NewReader(body))
			if err != nil {
				return err
			}
			if resp.StatusCode() != http.StatusOK {
				return apiError(resp.StatusCode(), resp.Body)
			}
			result := map[string]any{"request": req.Id.String(), "grant": grant.ID, "policyVersion": version, "status": "APPROVED"}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(result, func(t *output.Table) {
				t.Field("request", "approved")
				t.Field("grant", grant.ID)
				t.Field("policyVersion", strconv.FormatUint(version, 10))
			})
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "approve without asking")
	return cmd
}

// requestURL is the request's page in Portal. A request for SSH is answered there with the person's share (PROTOCOL.md
// 12.32), because its accounts, ports and end are chosen and signed in two documents.
func requestURL(portal, id string) string {
	return strings.TrimSuffix(portal, "/") + "/connect/requests/" + url.PathEscape(id)
}

// requesterDeviceKey binds the requester's device. The grant's device key is the key ID of the device's Ed25519
// public key (requesterDevice.publicKey). The key ID and the six words the server states must match what this
// computer derives from that key; any mismatch refuses the approval.
func requesterDeviceKey(req requestItem) (string, []string, error) {
	dev := req.RequesterDevice
	if dev == nil || dev.KeyId == "" {
		return "", nil, &clierr.Error{Exit: clierr.ExitInvalid, Code: "requester_device_unknown", Message: msg.T("requester_device_unknown")}
	}
	if dev.PublicKey == "" {
		return "", nil, &clierr.Error{Exit: clierr.ExitInvalid, Code: "requester_device_key_unavailable", Message: msg.T("requester_key_unavailable")}
	}
	raw, err := policy.DecodeBase64URL(dev.PublicKey)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return "", nil, &clierr.Error{Exit: clierr.ExitInvalid, Code: "requester_device_key_invalid", Message: msg.T("requester_key_invalid")}
	}
	keyID := policy.KeyIDFor(raw)
	if keyID != dev.KeyId {
		return "", nil, &clierr.Error{Exit: clierr.ExitInvalid, Code: "requester_device_key_mismatch", Message: msg.T("requester_key_mismatch")}
	}
	words := wordlist.Fingerprint(raw)
	if dev.Words != strings.Join(words, " ") {
		return "", nil, &clierr.Error{Exit: clierr.ExitInvalid, Code: "requester_device_words_mismatch", Message: msg.T("requester_words_mismatch")}
	}
	return keyID, words, nil
}

// buildRequestGrant is the one grant the request describes (matchRequestGrant on the server). deviceKeyID comes
// from requesterDeviceKey.
func buildRequestGrant(req connectapi.AccessRequest, deviceKeyID string, now time.Time) policy.Grant {
	grant := policy.Grant{
		ID: uuid.NewString(),
		Grantee: policy.Grantee{
			Type: "user", ID: req.RequesterUserId.String(), ChainRootKeyID: *req.RequesterChainRootKeyId,
		},
		Permissions: make([]string, 0, len(req.Permissions)),
		SSHAccounts: append([]string{}, req.SshAccounts...),
		DeviceKey:   deviceKeyID,
	}
	for _, p := range req.Permissions {
		grant.Permissions = append(grant.Permissions, string(p))
	}
	if req.DurationSec != nil {
		expires := policy.NewTimestamp(now.Add(time.Duration(*req.DurationSec) * time.Second))
		grant.ExpiresAt = &expires
	}
	return grant
}

// grantWords are the six words that identify the grant (the same canonical bytes the dashboard shows).
func grantWords(grant policy.Grant) (string, error) {
	raw, err := jcs.Marshal(grant)
	if err != nil {
		return "", err
	}
	return strings.Join(wordlist.Fingerprint(raw), " "), nil
}

func requestReview(req requestItem, grant policy.Grant, words string, deviceWords []string) string {
	accounts := strings.Join(req.SshAccounts, ", ")
	if accounts == "" {
		accounts = "—"
	}
	until := msg.T("permanent")
	if grant.ExpiresAt != nil {
		until = grant.ExpiresAt.Time.Local().Format("2006-01-02 15:04")
	}
	lines := []string{
		msg.T("review_title"),
		msg.T("review_who") + ptrText(req.RequesterName),
		msg.T("review_machine") + ptrText(req.MachineName),
		msg.T("review_device_words") + strings.Join(deviceWords, " "),
	}
	if req.RequesterDevice != nil && req.RequesterDevice.Label != "" {
		lines = append(lines[:3], append([]string{msg.T("review_device") + req.RequesterDevice.Label}, lines[3:]...)...)
	}
	if h := req.extra.Host; h != nil {
		host := strings.TrimSpace(h.Hostname + " " + h.OS)
		if host != "" {
			lines = append(lines, msg.T("review_host")+host)
		}
		if h.SourceIP != "" {
			lines = append(lines, msg.T("review_source_ip")+h.SourceIP)
		}
	}
	return strings.Join(append(lines,
		msg.T("review_permissions")+strings.Join(grant.Permissions, ", "),
		msg.T("review_accounts")+accounts,
		msg.T("review_until")+until,
		msg.T("review_grant_words")+words,
	), "\n")
}

// signRequestPolicy returns the next policy version of the machine, with the grant added, signed by this
// computer's device key and carrying the chain proof, as a policy upload does.
func signRequestPolicy(ctx context.Context, api *connectapi.ClientWithResponses, key *deviceKey, req connectapi.AccessRequest, grant policy.Grant) ([]byte, uint64, error) {
	draft, err := api.GetMachinePolicyDraftWithResponse(ctx, req.MachineId, nil)
	if err != nil {
		return nil, 0, err
	}
	if draft.JSON200 == nil {
		return nil, 0, apiError(draft.StatusCode(), draft.Body)
	}
	var head struct {
		Version  uint64 `json:"version"`
		PrevHash string `json:"prevHash"`
		Payload  string `json:"payload"`
	}
	if err := json.Unmarshal(draft.Body, &head); err != nil {
		return nil, 0, err
	}
	payload, err := policy.DecodeBase64URL(head.Payload)
	if err != nil {
		return nil, 0, err
	}
	var doc policy.MachinePolicy
	if err := json.Unmarshal(payload, &doc); err != nil {
		return nil, 0, err
	}
	doc.Grants = append(doc.Grants, grant)
	doc.Version = head.Version
	doc.PrevHash = head.PrevHash
	doc.IssuedAt = policy.NewTimestamp(time.Now())
	_, chains, err := chainProof(ctx, api)
	if err != nil {
		return nil, 0, err
	}
	env, err := key.Sign(doc)
	if err != nil {
		return nil, 0, err
	}
	env.Chains = chains
	canon, err := env.Canonical()
	if err != nil {
		return nil, 0, err
	}
	return canon, doc.Version, nil
}

func newRequestsDenyCmd(f *cmdutil.Factory) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "deny <request-id>",
		Short: "Deny an access request",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			req, err := findIncomingRequest(ctx, f, args[0])
			if err != nil {
				return err
			}
			if req.Status != connectapi.AccessRequestStatusPENDING {
				return clierr.UsageError("%s", msg.T("request_not_pending", args[0], string(req.Status)))
			}
			if err := cmdutil.Confirm(f.IOStreams, yes, msg.T("confirm_deny", ptrText(req.RequesterName), ptrText(req.MachineName))); err != nil {
				return err
			}
			api, err := newConnect(f)
			if err != nil {
				return err
			}
			resp, err := api.DenyAccessRequestWithBodyWithResponse(ctx, req.Id, "application/json", bytes.NewReader([]byte("{}")))
			if err != nil {
				return err
			}
			if resp.StatusCode() != http.StatusOK {
				return apiError(resp.StatusCode(), resp.Body)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(map[string]string{"request": req.Id.String(), "status": "DENIED"}, func(t *output.Table) {
				t.Field("request", "denied")
			})
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "deny without asking")
	return cmd
}
