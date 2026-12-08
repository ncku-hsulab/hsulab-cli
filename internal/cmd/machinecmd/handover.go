package machinecmd

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/wordlist"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// newHandoverCmd is `hsulab machine handover`: changing who controls a machine (PROTOCOL.md 12.1b). One flow serves
// every direction. The change's status decides the next step, never the kind of target: a lab target is ready to
// sign at once, a user target waits for that user's acceptance and then for a current signer to complete it.
func newHandoverCmd(f *cmdutil.Factory) *cobra.Command {
	var (
		to       string
		previous string
		yes      bool
	)
	cmd := &cobra.Command{
		Use:   "handover [<machine>] [--to <username>|lab] [--previous-owner keep|remove]",
		Short: "Hand a machine to another person or to the lab",
		Long: `Change who controls a machine. --to names a Portal username, or lab for the laboratory (its current
administrators then sign it). The previous owner stays as a member (keep, the default with --yes) or loses
every access (remove).

A lab target is signed and applied at once with this computer's device key. A person must accept first:
they run hsulab machine handover accept <id> on their own computer, and then a current signer runs
hsulab machine handover complete <id>. Anyone who proposed or signs can cancel an open change.

Without a machine, the command lists the changes waiting for you and the open changes on your machines.`,
		Example: `  hsulab machine handover pve --to lab
  hsulab machine handover gpu-01 --to ada --previous-owner keep
  hsulab machine handover list
  hsulab machine handover accept 7d1f4c52`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if len(args) == 0 {
				if to != "" || previous != "" || yes {
					return clierr.UsageError("%s", msg.T("handover_needs_machine"))
				}
				return listHandovers(ctx, f)
			}
			if to == "" {
				return clierr.UsageError("%s", msg.T("handover_needs_to"))
			}
			target, err := handoverTarget(to)
			if err != nil {
				return err
			}
			choice, err := previousOwnerChoice(ctx, f, previous, yes)
			if err != nil {
				return err
			}
			return proposeHandover(ctx, f, args[0], target, choice, yes)
		},
	}
	cmd.Flags().StringVar(&to, "to", "", "the new owner: a Portal username, or lab")
	cmd.Flags().StringVar(&previous, "previous-owner", "", "the previous owner: keep (stays a member) or remove (loses access)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask before proposing or signing")
	cmd.AddCommand(newHandoverListCmd(f), newHandoverAcceptCmd(f), newHandoverDeclineCmd(f), newHandoverCancelCmd(f), newHandoverCompleteCmd(f))
	return cmd
}

func newHandoverListCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List handovers waiting for you and open ones on your machines",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return listHandovers(cmd.Context(), f)
		},
	}
}

func newHandoverAcceptCmd(f *cmdutil.Factory) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "accept <id>",
		Short: "Accept a machine offered to you",
		Long:  "Accept a handover offered to you, with this computer's device key. Compare the six words with the offer first.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return acceptHandover(cmd.Context(), f, args[0], yes)
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "accept without asking")
	return cmd
}

func newHandoverDeclineCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "decline <id>",
		Short: "Decline a machine offered to you",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return declineHandover(cmd.Context(), f, args[0])
		},
	}
}

func newHandoverCancelCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "cancel <id>",
		Short: "Cancel an open handover",
		Long:  "Cancel an open handover. Its proposer and the machine's current signers may cancel it; nothing changes on the machine.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return cancelHandover(cmd.Context(), f, args[0])
		},
	}
}

func newHandoverCompleteCmd(f *cmdutil.Factory) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "complete <id>",
		Short: "Sign and apply a handover the new owner has accepted",
		Long:  "Sign the final version of a handover that its new owner has accepted, with this computer's device key, and apply it.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return completeHandover(cmd.Context(), f, args[0], yes)
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "sign without asking")
	return cmd
}

// handoverTarget reads --to: lab, a Portal user ID, or a username.
func handoverTarget(to string) (connectapi.AuthorityTarget, error) {
	to = strings.TrimSpace(to)
	if strings.EqualFold(to, "lab") {
		return connectapi.AuthorityTarget{Type: connectapi.AuthorityTargetTypeLab}, nil
	}
	if to == "" {
		return connectapi.AuthorityTarget{}, clierr.UsageError("%s", msg.T("handover_needs_to"))
	}
	if id, err := parseID(to); err == nil {
		return connectapi.AuthorityTarget{Type: connectapi.AuthorityTargetTypeUser, UserId: &id}, nil
	}
	username := strings.TrimPrefix(to, "@")
	return connectapi.AuthorityTarget{Type: connectapi.AuthorityTargetTypeUser, Username: &username}, nil
}

// previousOwnerChoice is --previous-owner, asked for when it is not given: keep (the default with --yes) or remove.
func previousOwnerChoice(ctx context.Context, f *cmdutil.Factory, flag string, yes bool) (connectapi.ProposeAuthorityRequestPreviousOwner, error) {
	switch flag {
	case "keep", "remove":
		return connectapi.ProposeAuthorityRequestPreviousOwner(flag), nil
	case "":
	default:
		return "", clierr.UsageError("%s", msg.T("handover_previous_invalid", flag))
	}
	if yes {
		return connectapi.ProposeAuthorityRequestPreviousOwnerKeep, nil
	}
	index, err := cmdutil.Select(ctx, f.IOStreams, msg.T("handover_previous_question"),
		[]string{msg.T("handover_keep_member"), msg.T("handover_remove_access")}, 0)
	if err != nil {
		return "", err
	}
	if index == 1 {
		return connectapi.ProposeAuthorityRequestPreviousOwnerRemove, nil
	}
	return connectapi.ProposeAuthorityRequestPreviousOwnerKeep, nil
}

// handoverView is what propose and complete print.
type handoverView struct {
	ID            string `json:"id"`
	MachineID     string `json:"machineId"`
	Machine       string `json:"machine"`
	Target        string `json:"target"`
	PreviousOwner string `json:"previousOwner"`
	Status        string `json:"status"`
	Version       int64  `json:"version,omitempty"`
	Next          string `json:"next,omitempty"`
}

func proposeHandover(ctx context.Context, f *cmdutil.Factory, ref string, target connectapi.AuthorityTarget, previous connectapi.ProposeAuthorityRequestPreviousOwner, yes bool) error {
	if err := ensureSigner(ctx, f); err != nil {
		return err
	}
	api, err := newConnect(f)
	if err != nil {
		return err
	}
	id, err := resolveMachine(ctx, api, ref)
	if err != nil {
		return err
	}
	m, err := getMachine(ctx, api, id)
	if err != nil {
		return err
	}
	targetName := handoverTargetLabel(target)
	question := msg.T("handover_confirm_user", m.Name, targetName)
	if target.Type == connectapi.AuthorityTargetTypeLab {
		question = msg.T("handover_confirm_lab", m.Name)
	}
	if err := cmdutil.ConfirmCtx(ctx, f.IOStreams, yes, question); err != nil {
		return err
	}
	resp, err := api.ProposeAuthorityChangeWithResponse(ctx, id, connectapi.ProposeAuthorityRequest{Target: target, PreviousOwner: previous})
	if err != nil {
		return err
	}
	if resp.JSON201 == nil {
		return explainHandoverRefused(apiError(resp.StatusCode(), resp.Body))
	}
	change := *resp.JSON201
	view := handoverView{ID: change.Id.String(), MachineID: id.String(), Machine: m.Name, Target: targetName, PreviousOwner: string(previous), Status: string(change.Status)}
	if change.Status == connectapi.AuthorityChangeStatusPENDINGSIGNATURE {
		version, err := signAndSubmit(ctx, f, api, id, change)
		if err != nil {
			return err
		}
		view.Status, view.Version = string(connectapi.AuthorityChangeStatusAPPLIED), version
		if err := offerLocalSessions(ctx, f, id, m.Name); err != nil {
			cmdutil.Status(f.IOStreams, "%s", msg.T("handover_local_unavailable", err))
		}
	}
	if change.Status == connectapi.AuthorityChangeStatusPENDINGACCEPTANCE {
		view.Next = msg.T("handover_next_accept", view.ID, view.ID)
	}
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(view, func(t *output.Table) {
		t.Field(msg.T("label_name"), view.Machine)
		t.Field(msg.T("handover_label_target"), view.Target)
		t.Field(msg.T("handover_label_previous"), previousLabel(previous))
		t.Field(msg.T("label_status"), handoverStatusLabel(view.Status))
		t.Field("ID", view.ID)
		if view.Next != "" {
			t.Field(msg.T("handover_label_next"), view.Next)
		}
	})
}

func acceptHandover(ctx context.Context, f *cmdutil.Factory, ref string, yes bool) error {
	if err := ensureSigner(ctx, f); err != nil {
		return err
	}
	api, err := newConnect(f)
	if err != nil {
		return err
	}
	offers, err := listOffers(ctx, api)
	if err != nil {
		return err
	}
	change, err := matchChange(offers, ref)
	if err != nil {
		return err
	}
	payload, doc, err := changeDocument(change)
	if err != nil {
		return err
	}
	hash, err := offerHashOf(doc)
	if err != nil {
		return err
	}
	if hash != change.OfferHash || doc.AuthorityChange == nil {
		return &clierr.Error{Exit: clierr.ExitInvalid, Code: "offer_mismatch", Message: msg.T("handover_offer_mismatch")}
	}
	question := msg.T("handover_confirm_accept", deref(change.MachineName), strings.Join(wordlist.Fingerprint(payload), " "))
	if err := cmdutil.ConfirmCtx(ctx, f.IOStreams, yes, question); err != nil {
		return err
	}
	key, err := enrollmentKey(f)
	if err != nil {
		return err
	}
	_, chains, err := chainProof(ctx, api)
	if err != nil {
		return err
	}
	version, err := changeVersion(change)
	if err != nil {
		return err
	}
	acc := policy.AuthorityAccept{
		Type:        policy.TypeAuthorityAccept,
		MachineID:   change.MachineId.String(),
		Version:     version,
		PrevHash:    change.PrevHash,
		OfferHash:   change.OfferHash,
		OwnerUserID: doc.OwnerUserID,
		AcceptedAt:  policy.NewTimestamp(time.Now()),
	}
	env, err := key.Sign(acc)
	if err != nil {
		return err
	}
	env.Chains = chains
	canon, err := env.Canonical()
	if err != nil {
		return err
	}
	resp, err := api.AcceptMachineAuthorityChangeWithBodyWithResponse(ctx, change.MachineId, change.Id, "application/json", bytes.NewReader(canon))
	if err != nil {
		return err
	}
	if resp.JSON200 == nil {
		return explainHandoverRefused(apiError(resp.StatusCode(), resp.Body))
	}
	cmdutil.Status(f.IOStreams, "%s", msg.T("handover_accepted", deref(change.MachineName)))
	return printView(f, handoverView{ID: change.Id.String(), MachineID: change.MachineId.String(), Machine: deref(change.MachineName), Status: string(connectapi.AuthorityChangeStatusPENDINGSIGNATURE)})
}

func declineHandover(ctx context.Context, f *cmdutil.Factory, ref string) error {
	api, err := newConnect(f)
	if err != nil {
		return err
	}
	offers, err := listOffers(ctx, api)
	if err != nil {
		return err
	}
	change, err := matchChange(offers, ref)
	if err != nil {
		return err
	}
	resp, err := api.DeclineMachineAuthorityChangeWithResponse(ctx, change.MachineId, change.Id)
	if err != nil {
		return err
	}
	if resp.JSON200 == nil {
		return explainHandoverRefused(apiError(resp.StatusCode(), resp.Body))
	}
	cmdutil.Status(f.IOStreams, "%s", msg.T("handover_declined", deref(change.MachineName)))
	return printView(f, handoverView{ID: change.Id.String(), MachineID: change.MachineId.String(), Machine: deref(change.MachineName), Status: string(connectapi.AuthorityChangeStatusDECLINED)})
}

func cancelHandover(ctx context.Context, f *cmdutil.Factory, ref string) error {
	api, err := newConnect(f)
	if err != nil {
		return err
	}
	machine, change, err := findOpenChange(ctx, api, ref)
	if err != nil {
		return err
	}
	resp, err := api.CancelMachineAuthorityChangeWithResponse(ctx, machine, change.Id)
	if err != nil {
		return err
	}
	if resp.JSON200 == nil {
		return explainHandoverRefused(apiError(resp.StatusCode(), resp.Body))
	}
	cmdutil.Status(f.IOStreams, "%s", msg.T("handover_canceled", deref(change.MachineName)))
	return printView(f, handoverView{ID: change.Id.String(), MachineID: machine.String(), Machine: deref(change.MachineName), Status: string(connectapi.AuthorityChangeStatusCANCELED)})
}

func completeHandover(ctx context.Context, f *cmdutil.Factory, ref string, yes bool) error {
	if err := ensureSigner(ctx, f); err != nil {
		return err
	}
	api, err := newConnect(f)
	if err != nil {
		return err
	}
	machine, open, err := findOpenChange(ctx, api, ref)
	if err != nil {
		return err
	}
	full, err := getChange(ctx, api, machine, open.Id)
	if err != nil {
		return err
	}
	if full.Status != connectapi.AuthorityChangeStatusPENDINGSIGNATURE {
		return &clierr.Error{Exit: clierr.ExitConflict, Code: "handover_not_ready", Message: msg.T("handover_not_ready", handoverStatusLabel(string(full.Status)))}
	}
	payload, _, err := changeDocument(full)
	if err != nil {
		return err
	}
	question := msg.T("handover_confirm_complete", deref(full.MachineName), strings.Join(wordlist.Fingerprint(payload), " "))
	if err := cmdutil.ConfirmCtx(ctx, f.IOStreams, yes, question); err != nil {
		return err
	}
	version, err := signAndSubmit(ctx, f, api, machine, full)
	if err != nil {
		return err
	}
	if err := offerLocalSessions(ctx, f, machine, deref(full.MachineName)); err != nil {
		cmdutil.Status(f.IOStreams, "%s", msg.T("handover_local_unavailable", err))
	}
	return printView(f, handoverView{ID: full.Id.String(), MachineID: machine.String(), Machine: deref(full.MachineName), Status: string(connectapi.AuthorityChangeStatusAPPLIED), Version: version})
}

// signAndSubmit signs the change's final document with this computer's device key and submits it. Connect applies
// it only when it is the exact document the change describes, so the document is checked against the change first.
func signAndSubmit(ctx context.Context, f *cmdutil.Factory, api *connectapi.ClientWithResponses, machine connectapi.Id, change connectapi.AuthorityChange) (int64, error) {
	payload, doc, err := changeDocument(change)
	if err != nil {
		return 0, err
	}
	if err := checkDocumentMatches(doc, change); err != nil {
		return 0, err
	}
	key, err := enrollmentKey(f)
	if err != nil {
		return 0, err
	}
	_, chains, err := chainProof(ctx, api)
	if err != nil {
		return 0, err
	}
	sig, err := key.SignBytes(payload)
	if err != nil {
		return 0, err
	}
	env := policy.NewEnvelope(payload, sig)
	env.Chains = chains
	canon, err := env.Canonical()
	if err != nil {
		return 0, err
	}
	resp, err := api.SubmitMachineAuthorityChangeWithBodyWithResponse(ctx, machine, change.Id, "application/json", bytes.NewReader(canon))
	if err != nil {
		return 0, err
	}
	if resp.JSON201 == nil {
		return 0, explainHandoverRefused(apiError(resp.StatusCode(), resp.Body))
	}
	return resp.JSON201.Version, nil
}

// listHandovers prints the offers waiting for the caller and the open changes on the machines the caller can see.
func listHandovers(ctx context.Context, f *cmdutil.Factory) error {
	api, err := newConnect(f)
	if err != nil {
		return err
	}
	offers, err := listOffers(ctx, api)
	if err != nil {
		return err
	}
	type row struct {
		ID      string `json:"id"`
		Role    string `json:"role"`
		Machine string `json:"machine"`
		Target  string `json:"target"`
		Status  string `json:"status"`
	}
	rows := []row{}
	for _, c := range offers {
		rows = append(rows, row{ID: c.Id.String(), Role: msg.T("handover_role_offer"), Machine: deref(c.MachineName), Target: handoverTargetLabel(c.Target), Status: handoverStatusLabel(string(c.Status))})
	}
	scope := connectapi.All
	list, err := api.ListMachinesWithResponse(ctx, &connectapi.ListMachinesParams{Scope: &scope})
	if err != nil {
		return err
	}
	if list.JSON200 == nil {
		return apiError(list.StatusCode(), list.Body)
	}
	for _, m := range list.JSON200.Items {
		detail, err := getMachine(ctx, api, m.Id)
		if err != nil || detail.PendingAuthorityChange == nil {
			continue
		}
		c := detail.PendingAuthorityChange
		rows = append(rows, row{ID: c.Id.String(), Role: msg.T("handover_role_machine"), Machine: m.Name, Target: handoverTargetLabel(c.Target), Status: handoverStatusLabel(string(c.Status))})
	}
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		cmdutil.Status(f.IOStreams, "%s", msg.T("handover_none"))
	}
	return printer.Print(rows, func(t *output.Table) {
		t.Header("ID", msg.T("handover_col_role"), msg.T("label_name"), msg.T("handover_label_target"), msg.T("label_status"))
		for _, r := range rows {
			t.Row(shortID(r.ID), r.Role, r.Machine, r.Target, r.Status)
		}
	})
}

// listOffers returns the changes of authority waiting for the caller's acceptance (GET /me/authority-changes).
func listOffers(ctx context.Context, api *connectapi.ClientWithResponses) ([]connectapi.AuthorityChange, error) {
	resp, err := api.ListMyAuthorityOffersWithResponse(ctx)
	if err != nil {
		return nil, err
	}
	if resp.JSON200 == nil {
		return nil, apiError(resp.StatusCode(), resp.Body)
	}
	return resp.JSON200.Items, nil
}

// findOpenChange finds an open change on the machines the caller can see, by full ID or unique prefix.
func findOpenChange(ctx context.Context, api *connectapi.ClientWithResponses, ref string) (connectapi.Id, connectapi.AuthorityChange, error) {
	scope := connectapi.All
	list, err := api.ListMachinesWithResponse(ctx, &connectapi.ListMachinesParams{Scope: &scope})
	if err != nil {
		return connectapi.Id{}, connectapi.AuthorityChange{}, err
	}
	if list.JSON200 == nil {
		return connectapi.Id{}, connectapi.AuthorityChange{}, apiError(list.StatusCode(), list.Body)
	}
	var open []connectapi.AuthorityChange
	machines := map[string]connectapi.Id{}
	for _, m := range list.JSON200.Items {
		detail, err := getMachine(ctx, api, m.Id)
		if err != nil || detail.PendingAuthorityChange == nil {
			continue
		}
		open = append(open, *detail.PendingAuthorityChange)
		machines[detail.PendingAuthorityChange.Id.String()] = m.Id
	}
	change, err := matchChange(open, ref)
	if err != nil {
		return connectapi.Id{}, connectapi.AuthorityChange{}, err
	}
	return machines[change.Id.String()], change, nil
}

// getChange reads one change with its document (GET /machines/{id}/authority-changes/{cid}).
func getChange(ctx context.Context, api *connectapi.ClientWithResponses, machine connectapi.Id, id connectapi.Id) (connectapi.AuthorityChange, error) {
	resp, err := api.GetMachineAuthorityChangeWithResponse(ctx, machine, id)
	if err != nil {
		return connectapi.AuthorityChange{}, err
	}
	if resp.JSON200 == nil {
		return connectapi.AuthorityChange{}, apiError(resp.StatusCode(), resp.Body)
	}
	return *resp.JSON200, nil
}

// matchChange finds a change by its full ID or a unique prefix of it.
func matchChange(changes []connectapi.AuthorityChange, ref string) (connectapi.AuthorityChange, error) {
	ref = strings.ToLower(strings.TrimSpace(ref))
	if ref == "" {
		return connectapi.AuthorityChange{}, clierr.UsageError("%s", msg.T("handover_needs_id"))
	}
	var found []connectapi.AuthorityChange
	for _, c := range changes {
		if strings.HasPrefix(c.Id.String(), ref) {
			found = append(found, c)
		}
	}
	switch len(found) {
	case 0:
		return connectapi.AuthorityChange{}, &clierr.Error{Exit: clierr.ExitNotFound, Code: "not_found", Message: msg.T("handover_not_found", ref), Hint: msg.T("handover_hint_list")}
	case 1:
		return found[0], nil
	default:
		return connectapi.AuthorityChange{}, &clierr.Error{Exit: clierr.ExitUsage, Code: "ambiguous", Message: msg.T("handover_ambiguous", ref)}
	}
}

// changeDocument decodes a change's document and checks that it is canonical, the bytes every signature covers.
func changeDocument(change connectapi.AuthorityChange) ([]byte, policy.MachinePolicy, error) {
	var doc policy.MachinePolicy
	if change.Payload == nil {
		return nil, doc, &clierr.Error{Exit: clierr.ExitError, Code: "handover_no_document", Message: msg.T("handover_no_document")}
	}
	payload, err := policy.DecodeBase64URL(*change.Payload)
	if err != nil {
		return nil, doc, &clierr.Error{Exit: clierr.ExitError, Code: "handover_malformed", Message: msg.T("handover_malformed")}
	}
	if canonical, err := jcs.Canonicalize(payload); err != nil || !bytes.Equal(canonical, payload) {
		return nil, doc, &clierr.Error{Exit: clierr.ExitError, Code: "handover_malformed", Message: msg.T("handover_malformed")}
	}
	if err := json.Unmarshal(payload, &doc); err != nil {
		return nil, doc, &clierr.Error{Exit: clierr.ExitError, Code: "handover_malformed", Message: msg.T("handover_malformed")}
	}
	return payload, doc, nil
}

// checkDocumentMatches refuses to sign a document that is not the change it claims to be: same version and head, and
// the authority the change names.
func checkDocumentMatches(doc policy.MachinePolicy, change connectapi.AuthorityChange) error {
	c := doc.AuthorityChange
	version, err := changeVersion(change)
	if err != nil {
		return err
	}
	if c == nil || doc.Version != version || doc.PrevHash != change.PrevHash || c.To.Type != string(change.Target.Type) {
		return &clierr.Error{Exit: clierr.ExitInvalid, Code: "offer_mismatch", Message: msg.T("handover_offer_mismatch")}
	}
	if change.Target.UserId != nil && c.To.UserID != change.Target.UserId.String() {
		return &clierr.Error{Exit: clierr.ExitInvalid, Code: "offer_mismatch", Message: msg.T("handover_offer_mismatch")}
	}
	return nil
}

// changeVersion is the policy version a change would take. Connect never sends a negative one.
func changeVersion(change connectapi.AuthorityChange) (uint64, error) {
	if change.Version < 0 {
		return 0, &clierr.Error{Exit: clierr.ExitInvalid, Code: "offer_mismatch", Message: msg.T("handover_offer_mismatch")}
	}
	return uint64(change.Version), nil
}

// offerHashOf is the hash an acceptance signs: the document's canonical form without its acceptance (PROTOCOL.md 12.1b).
func offerHashOf(doc policy.MachinePolicy) (string, error) {
	offer := doc
	if doc.AuthorityChange != nil {
		c := *doc.AuthorityChange
		c.Acceptance = nil
		offer.AuthorityChange = &c
	}
	raw, err := jcs.Marshal(offer)
	if err != nil {
		return "", err
	}
	return policy.HashBase64URL(raw), nil
}

// explainHandoverRefused adds what to do when Connect refuses a handover step.
func explainHandoverRefused(err error) error {
	e := clierr.AsError(err)
	switch e.Code {
	case "authority_change_pending":
		e.Hint = msg.T("handover_hint_pending")
	case "authority_change_stale":
		e.Hint = msg.T("handover_hint_stale")
	case "authority_not_accepted":
		e.Hint = msg.T("handover_hint_not_accepted")
	default:
		return explainSignRefused(err)
	}
	return e
}

// printView prints one change step.
func printView(f *cmdutil.Factory, view handoverView) error {
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(view, func(t *output.Table) {
		t.Field(msg.T("label_name"), view.Machine)
		t.Field(msg.T("label_status"), handoverStatusLabel(view.Status))
		t.Field("ID", view.ID)
	})
}

// targetLabel names a handover target for people: the lab, or the username (or user ID when no name is known).
func handoverTargetLabel(t connectapi.AuthorityTarget) string {
	switch {
	case t.Type == connectapi.AuthorityTargetTypeLab:
		return msg.T("handover_target_lab")
	case t.Username != nil && *t.Username != "":
		return *t.Username
	case t.UserId != nil:
		return t.UserId.String()
	default:
		return string(t.Type)
	}
}

func previousLabel(p connectapi.ProposeAuthorityRequestPreviousOwner) string {
	if p == connectapi.ProposeAuthorityRequestPreviousOwnerRemove {
		return msg.T("handover_remove_access")
	}
	return msg.T("handover_keep_member")
}

func handoverStatusLabel(status string) string {
	key := "handover_status_" + strings.ToLower(status)
	if text := msg.T(key); text != key {
		return text
	}
	return status
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}
