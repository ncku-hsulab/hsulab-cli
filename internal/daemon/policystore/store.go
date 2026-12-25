// Package policystore keeps hsulabd's verified machine policy: the current machine-policy/1
// version, the signer chain it pins, and every revocation ever received. All verification is
// done by pkg/policy; this package only persists the results and answers authorization
// questions from them. Revocations are persisted, so an older policy can never resurrect a
// grant (design section 1 "Security model"; protocol section 4.1).
package policystore

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/sysaccount"
	"github.com/ncku-hsulab/hsulab-cli/internal/fsutil"
)

// Kind is the kind of stream or action being authorized.
type Kind string

const (
	KindHTTPRoute Kind = "HTTP_ROUTE"
	KindForward   Kind = "FORWARD"
	KindSSH       Kind = "SSH"
	KindUDP       Kind = "UDP"
)

// Requester identifies who is asking. Device keys and user IDs come from the stream header
// (StreamHeader.Requester); Admin and Roles come from the verified user directory.
type Requester struct {
	UserID      string
	DeviceKeyID string
	// RootKeyID is the chain root that proved the requester (VerifyRequester).
	RootKeyID string
	Roles     []string
	Admin     bool
	// Owner is true when the requester's chain is one of the signers pinned in the policy (see Machine for its limits).
	Owner bool
	// Machine is true when the requester's key is a MACHINE link (a daemon originating the stream). A machine key
	// matches its owner's user and role grants and, on the owner's personal machines, the owner's declared services:
	// never any other port, SSH or administrator access, so a compromised machine cannot pivot to the owner's others.
	Machine bool
}

// ServicePort returns the port the verified policy publishes for the named service. It is false when no
// policy is in force or the service is not in it.
func (s *Store) ServicePort(service string) (int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doc == nil {
		return 0, false
	}
	svc, ok := findService(s.doc.Services, service)
	return svc.Port, ok
}

// Target is what the stream wants: a published service and port, or an SSH account.
type Target struct {
	Service string
	Port    int
	Account string
	// GrantID is the grant named in the StreamHeader; empty for the owner's own requests.
	GrantID string
}

// Decision is the result of Authorize. Reason is a stable code, never free text from the peer.
type Decision struct {
	Allowed bool
	Reason  string
}

func allow(reason string) Decision { return Decision{Allowed: true, Reason: reason} }
func deny(reason string) Decision  { return Decision{Allowed: false, Reason: reason} }

// Revocation is one item from the relay's revocation feed (control.proto Revocation).
type Revocation struct {
	Seq       uint64
	Kind      string // grant | device_key | user_disabled | machine_removed
	GrantID   string
	SubjectID string
}

// Reduction is one unsigned reduction from the owner, admin or signer (PROTOCOL U1-U4). Kind is
// disable_ssh, disable_portal_cert, remove_service, unpublish_route, disable_admins,
// disable_shared_server or remove_grantee_account; Target names the service or account it
// concerns (empty when the kind has none). ServerTime is when the server recorded it.
type Reduction struct {
	Seq        uint64    `json:"seq"`
	Kind       string    `json:"kind"`
	Target     string    `json:"target,omitempty"`
	ServerTime time.Time `json:"serverTime"`
}

// reductionKinds are the reduction kinds the overlay understands.
var reductionKinds = map[string]bool{
	"disable_ssh": true, "disable_portal_cert": true, "remove_service": true, "unpublish_route": true,
	"disable_admins": true, "disable_shared_server": true, "remove_grantee_account": true,
}

// persisted is the on-disk layout (Version 1). Keys are base64 raw public keys.
type persisted struct {
	Version      int    `json:"version"`
	MachineID    string `json:"machineId"`
	MachineKeyID string `json:"machineKeyId"`
	// MachinePublicKey is the machine's own Ed25519 key (base64url). A local reset-lock version is signed by
	// it, so the stored chain must be verifiable after a restart (PROTOCOL 12.1a, I4).
	MachinePublicKey string `json:"machinePublicKey,omitempty"`
	// OwnerUserID is fixed by genesis; later versions must repeat it (policy.CodeOwnerMismatch).
	OwnerUserID   string               `json:"ownerUserId"`
	PolicyVersion uint64               `json:"policyVersion"`
	HeadHash      string               `json:"headHash"`
	Signers       []policy.SignerChain `json:"signers"`
	PrevSigners   []policy.SignerChain `json:"prevSigners"`
	Envelope      []byte               `json:"envelope,omitempty"`
	Revoked       []string             `json:"revokedGrants"`
	// RevokedKeys is the one revocation table of this daemon: each revoked device key with its position
	// (policy.MachineState.RevokedKeys). See ApplyDeviceKeyRevocations.
	RevokedKeys   map[string]policy.RevokedKey `json:"revokedDeviceKeys,omitempty"`
	DisabledUsers []string                     `json:"disabledUsers"`
	Removed       bool                         `json:"removed"`
	RevocationSeq uint64                       `json:"revocationSeq"`
	Reductions    []Reduction                  `json:"reductions,omitempty"`
	ReductionSeq  uint64                       `json:"reductionSeq,omitempty"`
	// ReductionsClearedBelow is the greatest Policy.feed_seq accepted: reductions with a lower seq were cleared.
	ReductionsClearedBelow uint64 `json:"reductionsClearedBelow,omitempty"`
}

// upgradeRevokedKeys rewrites a state file written before the one revocation table (v0.1.27 and earlier) into the
// current layout. Those files hold revokedDeviceKeys as a list of key IDs and their positions in a separate
// revokedDeviceKeySeq map, whose values are a RevokedKey or, before protocol v0.2.0, a bare chain length. Each listed
// key keeps the position the old daemon held for it (an empty one when it had none), so no revocation is lost across
// the update. Any other file is returned unchanged.
func upgradeRevokedKeys(data []byte) ([]byte, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	list := bytes.TrimSpace(fields["revokedDeviceKeys"])
	if len(list) == 0 || list[0] != '[' {
		return data, nil
	}
	var ids []string
	if err := json.Unmarshal(list, &ids); err != nil {
		return nil, fmt.Errorf("revokedDeviceKeys: %w", err)
	}
	var positions map[string]json.RawMessage
	if raw, ok := fields["revokedDeviceKeySeq"]; ok {
		if err := json.Unmarshal(raw, &positions); err != nil {
			return nil, fmt.Errorf("revokedDeviceKeySeq: %w", err)
		}
	}
	keys := make(map[string]policy.RevokedKey, len(ids))
	for _, id := range ids {
		var at policy.RevokedKey
		if raw, ok := positions[id]; ok {
			var seq uint64
			if err := json.Unmarshal(raw, &seq); err == nil {
				at = policy.RevokedKey{ChainSeq: seq}
			} else if err := json.Unmarshal(raw, &at); err != nil {
				return nil, fmt.Errorf("revoked key %s: %w", id, err)
			}
		}
		keys[id] = at
	}
	table, err := json.Marshal(keys)
	if err != nil {
		return nil, err
	}
	fields["revokedDeviceKeys"] = table
	delete(fields, "revokedDeviceKeySeq")
	return json.Marshal(fields)
}

// Store is safe for concurrent use.
type Store struct {
	path     string
	verifier policy.Verifier

	mu      sync.Mutex
	state   policy.MachineState
	prev    []policy.SignerChain
	doc     *policy.MachinePolicy
	env     []byte
	users   map[string]struct{}
	removed bool
	revSeq  uint64
	// reductions is the overlay on top of the signed policy: the reductions the relay holds in force (ReplaceReductions
	// after each Welcome replay, ApplyReductions live, ClearReductionsBefore when a version supersedes them).
	reductions []Reduction
	redSeq     uint64
	// clearedBelow is the greatest Policy.feed_seq accepted: a reduction with a lower seq was cleared by Connect.
	clearedBelow uint64
	dir          Directory
	// systemAccount refuses system accounts for the same-name SSH default. Nil means sysaccount.IsSystem.
	systemAccount func(string) bool
}

// ErrNoPolicy means no policy has been accepted yet.
var ErrNoPolicy = errors.New("no machine policy accepted yet")

// Open loads the store at path, or starts an empty chain for machineID with the genesis signer
// chains when the file does not exist. machineKeyID is this machine's own key ID (genesis
// machineKeyId). The genesis signers are pinned by enrollment.
func Open(path, machineID, machineKeyID string, genesis []policy.SignerChain, v policy.Verifier) (*Store, error) {
	s := &Store{path: path, verifier: v, users: map[string]struct{}{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		s.state = policy.NewMachineState(machineID, machineKeyID, genesis)
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	data, err = upgradeRevokedKeys(data)
	if err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	var p persisted
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	if p.Version != 1 {
		return nil, fmt.Errorf("%s has unsupported version %d", path, p.Version)
	}
	if machineID != "" && p.MachineID != machineID {
		return nil, fmt.Errorf("%s belongs to machine %q", path, p.MachineID)
	}
	if machineKeyID != "" && p.MachineKeyID != machineKeyID {
		return nil, fmt.Errorf("%s pins machine key %q", path, p.MachineKeyID)
	}
	s.prev = slices.Clone(p.PrevSigners)
	var machineKey policy.PinnedKey
	if p.MachinePublicKey != "" {
		raw, err := policy.DecodeBase64URL(p.MachinePublicKey)
		if err != nil {
			return nil, fmt.Errorf("decode %s: machine key: %w", path, err)
		}
		pinned, err := policy.MachineState{MachineID: machineID, MachineKeyID: p.MachineKeyID}.WithMachineKey(ed25519.PublicKey(raw))
		if err != nil {
			return nil, fmt.Errorf("%s: machine key: %w", path, err)
		}
		machineKey = pinned.MachineKey
	}
	s.state = policy.MachineState{
		MachineID:    machineID,
		MachineKeyID: p.MachineKeyID,
		OwnerUserID:  p.OwnerUserID,
		Version:      p.PolicyVersion,
		HeadHash:     p.HeadHash,
		Signers:      slices.Clone(p.Signers),
		Revoked:      map[string]struct{}{},
		RevokedKeys:  map[string]policy.RevokedKey{},
		MachineKey:   machineKey,
	}
	// The kind is the authority's (PROTOCOL.md 12.1b). It is not persisted separately: the stored head names it.
	if s.state.Version > 0 {
		kind, err := storedKind(p.Envelope)
		if err != nil {
			return nil, fmt.Errorf("decode %s: %w", path, err)
		}
		s.state.Kind = kind
	}
	for _, id := range p.Revoked {
		s.state.Revoked[id] = struct{}{}
	}
	for id, at := range p.RevokedKeys {
		s.state.RevokedKeys[id] = at
	}
	for _, id := range p.DisabledUsers {
		s.users[id] = struct{}{}
	}
	s.removed = p.Removed
	s.revSeq = p.RevocationSeq
	s.reductions = slices.Clone(p.Reductions)
	s.redSeq = p.ReductionSeq
	s.clearedBelow = p.ReductionsClearedBelow
	if len(p.Envelope) > 0 {
		// Re-verify the stored document against the signers that were allowed to sign it.
		// A file edited on disk fails here instead of being trusted.
		env, err := policy.DecodeEnvelope(p.Envelope)
		if err != nil {
			return nil, fmt.Errorf("stored policy: %w", err)
		}
		// Revocations do not apply to stored versions: they were valid when accepted.
		var doc policy.MachinePolicy
		raw, err := policy.DecodeBase64URL(env.Payload)
		if err != nil {
			return nil, fmt.Errorf("stored policy: %w", err)
		}
		switch {
		case s.state.MachineKey.Public != nil && s.isSignedByMachine(env):
			// A local reset-lock version: only the machine's own key signed it (PROTOCOL 12.1a).
			payload, err := v.VerifyEnvelope(env, []policy.PinnedKey{s.state.MachineKey})
			if err != nil {
				return nil, fmt.Errorf("stored policy no longer verifies: %w", err)
			}
			if doc, err = policy.MachinePolicyOf(payload); err != nil {
				return nil, fmt.Errorf("stored policy: %w", err)
			}
		case policy.IsApprovalPayload(raw):
			// Version 1 is the enrollment approval bundle, verified against the signers that were pinned (PROTOCOL 12.1a).
			ap, err := v.AcceptApproval(env, s.prev, nil, time.Time{})
			if err != nil {
				return nil, fmt.Errorf("stored policy no longer verifies: %w", err)
			}
			doc = ap.Genesis
		default:
			// A session key's delegation may have expired since (PROTOCOL.md 12.3): like revocations, expiry does
			// not apply to a stored version, so its delegation is checked as of the version's own signed issuedAt.
			atSigning := v
			if issued, ok := signedIssuedAt(raw); ok {
				atSigning.Now = func() time.Time { return issued }
			}
			payload, err := atSigning.VerifySigners(env, s.prev, nil)
			if err != nil {
				return nil, fmt.Errorf("stored policy no longer verifies: %w", err)
			}
			if err := json.Unmarshal(payload, &doc); err != nil {
				return nil, fmt.Errorf("stored policy: %w", err)
			}
		}
		// The verified document is the one in force. Without it the store answers every request
		// with no_policy after a restart, until a newer version arrives.
		s.doc = &doc
		s.env = p.Envelope
		// The high-risk rule and the backdating check compare the next version with this one.
		s.state.Previous = &doc
	}
	return s, nil
}

// signedIssuedAt reads issuedAt from a stored policy payload. The value is covered by the signatures that are
// verified with it, so a file edited on disk cannot move it without failing verification.
func signedIssuedAt(raw []byte) (time.Time, bool) {
	var head struct {
		IssuedAt policy.Timestamp `json:"issuedAt"`
	}
	if json.Unmarshal(raw, &head) != nil || head.IssuedAt.IsZero() {
		return time.Time{}, false
	}
	return head.IssuedAt.Time, true
}

// InstallGenesis pins the confirmed signer chains and installs version 1 from an enrollment approval bundle in one
// step (PROTOCOL.md 12.1a). The bundle is verified against signers, and its genesis must pin exactly those signers.
// It only works while the store holds no policy, so a machine cannot be re-enrolled under a different owner.
func (s *Store) InstallGenesis(signers []policy.SignerChain, envelopeBytes []byte, now time.Time) (policy.MachinePolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doc != nil || s.state.Version != 0 {
		return policy.MachinePolicy{}, ErrAlreadyEnrolled
	}
	if len(signers) == 0 {
		return policy.MachinePolicy{}, errors.New("genesis needs at least one pinned signer")
	}
	env, err := policy.DecodeEnvelope(envelopeBytes)
	if err != nil {
		return policy.MachinePolicy{}, err
	}
	// The machine ID is taken from the bundle's genesis.
	next := s.state
	next.MachineID = ""
	next.Signers = slices.Clone(signers)
	doc, state, err := next.AcceptApproval(env, s.verifier, now)
	if err != nil {
		return policy.MachinePolicy{}, err
	}
	canonical, err := env.Canonical()
	if err != nil {
		return policy.MachinePolicy{}, err
	}
	s.prev = slices.Clone(signers)
	s.state = state
	s.doc = &doc
	s.env = canonical
	if err := s.saveLocked(); err != nil {
		return policy.MachinePolicy{}, fmt.Errorf("persist policy: %w", err)
	}
	return doc, nil
}

// ErrAlreadyEnrolled means a policy was accepted before.
var ErrAlreadyEnrolled = errors.New("machine already has a policy")

// Accept verifies a relay-delivered policy envelope and, if it passes the chain rules,
// persists it. A rejected document leaves the store unchanged.
func (s *Store) Accept(envelopeBytes []byte, now time.Time) (policy.MachinePolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	env, err := policy.DecodeEnvelope(envelopeBytes)
	if err != nil {
		return policy.MachinePolicy{}, err
	}
	doc, next, err := s.state.AcceptPolicy(env, s.verifier, now)
	if err != nil {
		return policy.MachinePolicy{}, err
	}
	canonical, err := env.Canonical()
	if err != nil {
		return policy.MachinePolicy{}, err
	}
	prevSigners := s.state.Signers
	s.prev = slices.Clone(prevSigners)
	s.state = next
	s.doc = &doc
	s.env = canonical
	if err := s.saveLocked(); err != nil {
		return policy.MachinePolicy{}, fmt.Errorf("persist policy: %w", err)
	}
	return doc, nil
}

// ResetLockEnvelope signs the next policy version with the machine's own key (a local reset-lock, PROTOCOL
// 12.1a, I4). The version keeps the current document and replaces the signers with signers, which is what a
// chain reset needs. It only signs: the store changes when the version is accepted, through Accept or as the
// relay delivers it after Connect stores it, so a version that never reaches Connect does not diverge the chain.
func (s *Store) ResetLockEnvelope(signers []policy.SignerChain, priv ed25519.PrivateKey, now time.Time) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.env) == 0 {
		return nil, ErrNoPolicy
	}
	if s.state.MachineKey.Public == nil {
		return nil, errors.New("machine key is not pinned")
	}
	if len(priv) != ed25519.PrivateKeySize || !bytes.Equal(priv.Public().(ed25519.PublicKey), s.state.MachineKey.Public) {
		return nil, errors.New("machine private key does not match the pinned machine key")
	}
	cur, err := policy.DecodeEnvelope(s.env)
	if err != nil {
		return nil, err
	}
	raw, err := policy.DecodeBase64URL(cur.Payload)
	if err != nil {
		return nil, err
	}
	doc, err := policy.MachinePolicyOf(raw)
	if err != nil {
		return nil, err
	}
	doc.Version = s.state.Version + 1
	doc.PrevHash = s.state.HeadHash
	doc.Signers = slices.Clone(signers)
	doc.IssuedAt = policy.NewTimestamp(now.UTC().Truncate(time.Second))
	payload, err := jcs.Marshal(doc)
	if err != nil {
		return nil, err
	}
	sig, err := policy.SignEd25519(s.state.MachineKey, priv, payload)
	if err != nil {
		return nil, err
	}
	return policy.NewEnvelope(payload, sig).Canonical()
}

// PinMachineKey pins the machine's own public key, so a version signed by it (a local reset-lock, PROTOCOL
// 12.1a) is accepted. The key is persisted with the next accepted version.
func (s *Store) PinMachineKey(pub ed25519.PublicKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.state.WithMachineKey(pub)
	if err != nil {
		return err
	}
	s.state = st
	return nil
}

// isSignedByMachine reports whether env carries a signature by the pinned machine key.
func (s *Store) isSignedByMachine(env policy.Envelope) bool {
	return s.state.SignedByMachineKey(env)
}

// ApplyRevocations applies a batch from the relay feed. Items with a sequence number at or
// below the last applied one are ignored. It returns the highest sequence applied.
func (s *Store) ApplyRevocations(items []Revocation) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, item := range items {
		if item.Seq <= s.revSeq {
			continue
		}
		switch item.Kind {
		case "grant":
			s.state = s.state.WithRevocation(item.GrantID)
		case "device_key":
			// The position is applied by ApplyDeviceKeyRevocations once the directory has verified it. The
			// sequence number still advances here, so the relay does not resend the item.
		case "user_disabled":
			s.users[item.SubjectID] = struct{}{}
		case "machine_removed":
			s.removed = true
		default:
			return s.revSeq, fmt.Errorf("unknown revocation kind %q", item.Kind)
		}
		s.revSeq = item.Seq
	}
	return s.revSeq, s.saveLocked()
}

// ApplyReductions adds reductions from the relay feed. Sequence numbers at or below the last applied
// one are ignored. It returns the highest sequence applied.
func (s *Store) ApplyReductions(items []Reduction) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range items {
		if r.Seq <= s.redSeq || r.Seq < s.clearedBelow {
			continue
		}
		if err := checkReduction(r); err != nil {
			return s.redSeq, err
		}
		s.reductions = append(s.reductions, r)
		s.redSeq = r.Seq
	}
	return s.redSeq, s.saveLocked()
}

// ReplaceReductions makes the overlay exactly items: the reductions the relay holds in force, which it replays after
// every Welcome (PROTOCOL.md 12.20). A reduction Connect cleared is not among them, so it is lifted here too, and one
// a version accepted meanwhile supersedes (a lower seq than its feed_seq) is dropped.
func (s *Store) ReplaceReductions(items []Reduction) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make([]Reduction, 0, len(items))
	for _, r := range items {
		if err := checkReduction(r); err != nil {
			return err
		}
		if r.Seq < s.clearedBelow {
			continue
		}
		if !slices.ContainsFunc(next, func(o Reduction) bool { return o.Seq == r.Seq }) {
			next = append(next, r)
		}
		s.redSeq = max(s.redSeq, r.Seq)
	}
	s.reductions = next
	return s.saveLocked()
}

// ClearReductionsBefore lifts the reductions a policy version accepted at feedSeq supersedes: those with a lower seq,
// which Connect cleared when it accepted the version (Policy.feed_seq, PROTOCOL.md 12.20 S1 and 12.26). 0 clears none.
func (s *Store) ClearReductionsBefore(feedSeq uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if feedSeq <= s.clearedBelow {
		return nil
	}
	s.clearedBelow = feedSeq
	s.reductions = slices.DeleteFunc(s.reductions, func(r Reduction) bool { return r.Seq < feedSeq })
	return s.saveLocked()
}

// checkReduction checks a reduction's kind and target shape.
func checkReduction(r Reduction) error {
	if !reductionKinds[r.Kind] {
		return fmt.Errorf("unknown reduction kind %q", r.Kind)
	}
	return checkReductionTarget(r)
}

// Reduced reports whether an active reduction of kind covers target (see reduced).
func (s *Store) Reduced(kind, target string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reduced(kind, target)
}

// reduced reports whether an active reduction of kind covers target ("" matches any target of
// that kind only when the reduction has no target).
func (s *Store) reduced(kind, target string) bool {
	for _, r := range s.reductions {
		if r.Kind == kind && (r.Target == "" || r.Target == target) {
			return true
		}
	}
	return false
}

// MachineState returns a copy of the chain state removals and revocations are checked against.
func (s *Store) MachineState() policy.MachineState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// RevokedDeviceKeys returns the revoked device key IDs (sorted), so the principals index can refuse
// their certificates even when the owner's chain would otherwise allow them.
func (s *Store) RevokedDeviceKeys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sortedKeys(s.state.RevokedKeys)
}

// PortalCertDisabled reports whether the overlay turns Portal-certificate logins off (disable_portal_cert).
// The principals index is built without them; the SSH tunnel is not affected.
func (s *Store) PortalCertDisabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reduced("disable_portal_cert", "")
}

// SharedServerReduced reports whether the overlay turns shared-server mode off (disable_shared_server).
// The signed policy may still say enabled; the overlay wins until a newer signed version is accepted.
func (s *Store) SharedServerReduced() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reduced("disable_shared_server", "")
}

// Version returns the accepted policy version and head hash, for Hello.
func (s *Store) Version() (uint64, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.Version, s.state.HeadHash
}

// RevocationSeq returns the highest applied revocation sequence, for Hello.revocations_seen.
func (s *Store) RevocationSeq() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revSeq
}

// Policy returns the current verified document.
func (s *Store) Policy() (policy.MachinePolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doc == nil {
		return policy.MachinePolicy{}, ErrNoPolicy
	}
	return *s.doc, nil
}

// Removed reports whether a machine_removed revocation was received.
func (s *Store) Removed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.removed
}

// GrantOwner and GrantAdmin are the pseudo-grant IDs for the owner's and administrators' own
// access (AccessEntry.grant_id, PROTOCOL S6). They are never grant IDs in a policy.
const (
	GrantOwner = "owner"
	GrantAdmin = "admin"
)

// Authorize decides whether a stream of kind may reach target for requester. The daemon is the
// authority: it re-checks grants, revocations, device bindings and the clock on every stream.
// target.GrantID is the grant named in the StreamHeader and is matched exactly. An empty grant
// ID is the owner's own request (control.proto StreamHeader.grant_id).
func (s *Store) Authorize(now time.Time, req Requester, kind Kind, target Target) Decision {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.removed {
		return deny("machine_removed")
	}
	if s.doc == nil {
		return deny("no_policy")
	}
	if _, ok := s.users[req.UserID]; ok && req.UserID != "" {
		return deny("user_disabled")
	}
	if _, ok := s.state.RevokedKeys[req.DeviceKeyID]; ok && req.DeviceKeyID != "" {
		return deny("device_key_revoked")
	}
	doc := s.doc
	svc, hasSvc := findService(doc.Services, target.Service)
	// A machine key (a daemon's own key) never logs in and never acts as an administrator. As the owner it reaches
	// only declared services (below), so a compromised machine cannot pivot to its owner's other machines.
	if req.Machine && kind == KindSSH {
		return deny("machine_key_no_ssh")
	}
	if req.Machine && target.GrantID == GrantAdmin {
		return deny("machine_key_not_admin")
	}
	ownerRequest := target.GrantID == GrantOwner || (target.GrantID == "" && req.Owner)
	// The overlay applies on top of the signed policy (PROTOCOL U1-U4).
	if kind == KindSSH && s.reduced("disable_ssh", "") {
		return deny("reduced:disable_ssh")
	}
	// disable_portal_cert is not checked here: it turns off Portal-certificate logins only (the
	// principals index, see PortalCertDisabled). The SSH tunnel stays open; disable_ssh closes it.
	if kind == KindSSH && target.Account != "" && req.UserID != "" && s.reduced("remove_grantee_account", req.UserID+":"+target.Account) {
		return deny("reduced:remove_grantee_account")
	}
	if target.Service != "" && s.reduced("remove_service", target.Service) {
		return deny("reduced:remove_service")
	}
	if kind == KindHTTPRoute && s.reduced("unpublish_route", target.Service) {
		return deny("reduced:unpublish_route")
	}
	if target.GrantID == GrantAdmin && s.reduced("disable_admins", "") {
		return deny("reduced:disable_admins")
	}

	switch kind {
	case KindHTTPRoute:
		// D12: only services the owner signed as publicRoute accept public traffic.
		if !hasSvc || !svc.PublicRoute {
			return deny("public_route_not_allowed")
		}
		if target.Port != 0 && target.Port != svc.Port {
			return deny("route_port_mismatch")
		}
		return allow("public_route")
	case KindForward, KindUDP:
		published := hasSvc && svc.Port == target.Port
		switch {
		case ownerRequest:
			if !req.Owner {
				return deny("not_owner")
			}
			if published {
				return allow(GrantOwner)
			}
			if req.Machine {
				return deny("machine_key_not_owner")
			}
			if doc.OwnerAnyPort {
				return allow(GrantOwner)
			}
			return deny("service_not_published")
		case target.GrantID == GrantAdmin:
			if !req.Admin || !doc.AdminsAllowed.Tunnel {
				return deny("not_admin")
			}
			if published {
				return allow("admin_tunnel")
			}
			return deny("service_not_published")
		case target.GrantID == "":
			return deny("grant_required")
		}
		if !published {
			return deny("service_not_published")
		}
		if _, ok := s.matchGrant(now, req, "FORWARD", target.GrantID); ok {
			return allow("grant")
		}
		return deny("no_grant")
	case KindSSH:
		if !doc.SSH.Enabled {
			return deny("ssh_disabled")
		}
		if ownerRequest {
			if req.Owner {
				return allow(GrantOwner)
			}
			return deny("not_owner")
		}
		if target.Account == "" {
			return deny("account_required")
		}
		if target.GrantID == GrantAdmin {
			if req.Admin && slices.Contains(doc.AdminsAllowed.SSHAccounts, target.Account) {
				return allow("admin_account")
			}
			return deny("not_admin")
		}
		if target.GrantID == "" {
			return deny("grant_required")
		}
		if g, ok := s.matchGrant(now, req, "SSH", target.GrantID); ok && s.grantAccount(doc, g, target.Account) {
			return allow("grant")
		}
		return deny("no_grant")
	}
	return deny("unknown_kind")
}

// grantAccount reports whether an SSH grant lets its grantee log in as account: one the grant names, or,
// for a grant that names none, one of the grantee's login accounts (account map, else the same-name default).
func (s *Store) grantAccount(doc *policy.MachinePolicy, g policy.Grant, account string) bool {
	if len(g.SSHAccounts) > 0 {
		return slices.Contains(g.SSHAccounts, account)
	}
	return g.Grantee.Type == "user" && slices.Contains(s.loginAccounts(doc, g.Grantee.ID, g.Grantee.ChainRootKeyID, true), account)
}

// LoginAccounts returns the local accounts one user chain logs in as: the account map's entries for it,
// or, when sameName is set and the account map names the user nowhere (under no chain), the same-name
// default (policy.DefaultSSHAccount of the directory username) unless that is a system account here.
// Shared-server account creation passes sameName false: the default never creates an account.
func (s *Store) LoginAccounts(userID, rootKeyID string, sameName bool) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doc == nil {
		return nil
	}
	return s.loginAccounts(s.doc, userID, rootKeyID, sameName)
}

func (s *Store) loginAccounts(doc *policy.MachinePolicy, userID, rootKeyID string, sameName bool) []string {
	if s.chainRootReplacedLocked(userID, rootKeyID) {
		return nil
	}
	if mapped := policy.MappedSSHAccounts(*doc, userID, rootKeyID); len(mapped) > 0 || !sameName {
		return mapped
	}
	// An entry for the person under another chain also replaces the default (the account map names users
	// only). Without a fresh directory the username is unknown, so the default fails closed.
	for _, m := range doc.SSH.AccountMap {
		if m.Grantee.Type == "user" && m.Grantee.ID == userID {
			return nil
		}
	}
	if s.dir == nil {
		return nil
	}
	username, ok := s.dir.Username(userID)
	if !ok {
		return nil
	}
	account, ok := policy.DefaultSSHAccount(username)
	if !ok {
		return nil
	}
	system := s.systemAccount
	if system == nil {
		system = sysaccount.IsSystem
	}
	if system(account) {
		return nil
	}
	return []string{account}
}

// SetSystemAccountCheck replaces the system-account check of the same-name default (tests).
func (s *Store) SetSystemAccountCheck(f func(string) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.systemAccount = f
}

// matchGrant returns the grant with exactly this ID when it is live for req: not revoked, active
// at now, carrying perm, bound to req's device key if it has one, and granted to req.
func (s *Store) matchGrant(now time.Time, req Requester, perm, id string) (policy.Grant, bool) {
	for _, g := range s.doc.Grants {
		if g.ID != id {
			continue
		}
		if _, revoked := s.state.Revoked[g.ID]; revoked {
			return policy.Grant{}, false
		}
		if !slices.Contains(g.Permissions, perm) || !policy.GrantActive(g.ExpiresAt, now) {
			return policy.Grant{}, false
		}
		if g.DeviceKey != "" && g.DeviceKey != req.DeviceKeyID {
			return policy.Grant{}, false
		}
		if !granteeMatches(g.Grantee, req) || !s.grantOwnerActive(g.Grantee) {
			return policy.Grant{}, false
		}
		return g, true
	}
	return policy.Grant{}, false
}

// granteeMatches checks the grantee. A user grant pins the person's chain root, so the grant
// applies only to a requester whose proven chain has that root. A role grant cannot pin a root
// (PROTOCOL S6, documented weaker rule); it needs role membership in Requester.Roles, which only a
// verified directory can supply. None is wired yet, so role grants fail closed.
func granteeMatches(g policy.Grantee, req Requester) bool {
	switch g.Type {
	case "user":
		return req.UserID != "" && g.ID == req.UserID && req.RootKeyID != "" && g.ChainRootKeyID == req.RootKeyID
	case "role":
		return slices.Contains(req.Roles, g.ID)
	}
	return false
}

// userDisabled reports whether dir's latest verified snapshot lists userID as not ACTIVE. A disabled user keeps no
// owner rights, whatever the policy pins.
func userDisabled(dir Directory, userID string) bool {
	return dir != nil && dir.UserDisabled(userID)
}

// OwnerActive reports whether userID keeps owner rights on a personal machine: the latest verified snapshot does not
// list the user as disabled. Without a snapshot the signed policy alone decides, as it does for a personal machine.
func (s *Store) OwnerActive(userID string) bool {
	s.mu.Lock()
	dir := s.dir
	s.mu.Unlock()
	return !userDisabled(dir, userID)
}

// grantOwnerActive reports whether a grant's grantee is still a person Portal lists as ACTIVE in a fresh directory
// snapshot (PROTOCOL.md 12.1c, H4). A user grant counts only then, so a disabled user loses it even when the
// unsigned relay feed has not said so. Role grants already get their roles only from an ACTIVE member.
func (s *Store) grantOwnerActive(g policy.Grantee) bool {
	if g.Type != "user" {
		return true
	}
	if s.dir == nil {
		return false
	}
	// The grant pins a chain root: it must be the person's current root in a fresh snapshot (fails closed).
	_, ok := s.dir.Member(g.ID)
	return ok && s.dir.ChainRootCurrent(g.ID, g.ChainRootKeyID)
}

// DirectoryFreshUntil returns when the held directory snapshot stops being fresh. ok is false without one. The
// principals index bounds its user-grant entries by it, so they expire with the snapshot (H4).
func (s *Store) DirectoryFreshUntil() (time.Time, bool) {
	s.mu.Lock()
	dir := s.dir
	s.mu.Unlock()
	if dir == nil {
		return time.Time{}, false
	}
	return dir.FreshUntil()
}

// Directory is Portal's verified directory snapshot (directory.Cache). Every answer that grants something fails
// closed without a fresh snapshot.
type Directory interface {
	// Member returns the roles of an ACTIVE user. ok is false without a fresh snapshot or for an absent or inactive user.
	Member(userID string) (roles []string, ok bool)
	// PasskeyBound reports whether rootKeyID is a signing Passkey and the current chain root of userID in a fresh
	// snapshot (PROTOCOL.md 12.1a). Roles apply to a chain only through such a root.
	PasskeyBound(userID, rootKeyID string) bool
	// PasskeyKeyIDs returns the signing Passkey key IDs of userID. fresh is false without a fresh snapshot.
	PasskeyKeyIDs(userID string) (ids []string, fresh bool)
	// ChainRootCurrent reports whether rootKeyID is userID's current chain root in a fresh snapshot.
	ChainRootCurrent(userID, rootKeyID string) bool
	// ChainRootReplaced reports whether the latest snapshot, fresh or stale, lists another root for userID.
	ChainRootReplaced(userID, rootKeyID string) bool
	// IsAdmin is the one administrator rule: an administrator of a fresh snapshot through exactly rootKeyID.
	IsAdmin(userID, rootKeyID string) bool
	// AdminChains lists the administrators of a fresh snapshot with their chain roots, and when the list goes stale.
	AdminChains() (chains []policy.SignerChain, freshUntil time.Time, ok bool)
	// UserDisabled reports whether the latest snapshot, fresh or stale, lists userID as not ACTIVE.
	UserDisabled(userID string) bool
	// FreshUntil returns when the held snapshot stops being fresh; ok is false without one.
	FreshUntil() (time.Time, bool)
	// Username returns the Portal username of an ACTIVE user from a fresh snapshot.
	Username(userID string) (string, bool)
}

// KindLabMachine is the machine-policy kind of a lab machine.
const KindLabMachine = "LAB"

// chainRootReplacedLocked reports whether the directory replaced the chain userID / rootKeyID (a reset). Such a chain
// proves no identity, the owner's included. The caller holds s.mu.
func (s *Store) chainRootReplacedLocked(userID, rootKeyID string) bool {
	return s.dir != nil && s.dir.ChainRootReplaced(userID, rootKeyID)
}

// Admins returns the current administrators, each with the chain it must log in through, from a fresh directory
// snapshot, and when that answer expires. It is empty without a fresh snapshot. The principals index lists them for
// the "admin" pseudo-grant.
func (s *Store) Admins() ([]policy.SignerChain, time.Time) {
	s.mu.Lock()
	dir := s.dir
	revoked := maps.Clone(s.state.RevokedKeys)
	s.mu.Unlock()
	if dir == nil {
		return nil, time.Time{}
	}
	chains, until, ok := dir.AdminChains()
	if !ok {
		return nil, time.Time{}
	}
	// A revoked chain root loses the administrator rule at once (H-8).
	return slices.DeleteFunc(chains, func(sc policy.SignerChain) bool {
		_, bad := revoked[sc.RootKeyID]
		return bad
	}), until
}

// IsAdmin reports whether the chain userID / rootKeyID is an administrator now (isAdminLocked).
func (s *Store) IsAdmin(userID, rootKeyID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isAdminLocked(userID, rootKeyID)
}

// isAdminLocked is the directory's administrator rule for a chain whose root this daemon has not revoked: a revoked
// chain root loses the administrator rule at once (H-8). The caller holds s.mu.
func (s *Store) isAdminLocked(userID, rootKeyID string) bool {
	if s.dir == nil {
		return false
	}
	if _, revoked := s.state.RevokedKeys[rootKeyID]; revoked {
		return false
	}
	return s.dir.IsAdmin(userID, rootKeyID)
}

// ConflictHead is the head recorded for a device key that verified revocations name with two different heads at one chain
// length. An empty head matches no chain, so every link the key signed up to that length is refused, on every fork: the
// daemon cannot tell which head is canonical, so it trusts neither.
const ConflictHead = ""

// ApplyDeviceKeyRevocations records verified key revocations (directory.Cache.VerifyRevocations) in the one revocation
// table of this daemon, which is persisted with the policy state. Each key keeps one position by one rule:
//   - the first position seen for a key is recorded;
//   - a position with the same chain length and a different head, or any position of a key already in conflict, means
//     refuse: the key is recorded at the lower length with ConflictHead;
//   - otherwise the lower chain length is kept, so an input can lower a position but never raise it.
//
// The state is saved when a position changed.
func (s *Store) ApplyDeviceKeyRevocations(docs []policy.KeyRevocation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for _, d := range docs {
		at := policy.RevokedKey{ChainSeq: d.RevokedAtChainSeq, HeadHash: d.RevokedAtHeadHash}
		cur, ok := s.state.RevokedKeys[d.KeyID]
		next := mergeRevocation(cur, ok, at)
		if ok && next == cur {
			continue
		}
		s.state = s.state.WithDeviceKeyRevocation(d.KeyID, next)
		changed = true
	}
	if !changed {
		return nil
	}
	return s.saveLocked()
}

// mergeRevocation is the rule of ApplyDeviceKeyRevocations for one key: cur is the recorded position (held reports
// whether there is one) and at the new one.
func mergeRevocation(cur policy.RevokedKey, held bool, at policy.RevokedKey) policy.RevokedKey {
	switch {
	case !held:
		return at
	case cur.HeadHash == ConflictHead || (cur.ChainSeq == at.ChainSeq && cur.HeadHash != at.HeadHash):
		return policy.RevokedKey{ChainSeq: min(cur.ChainSeq, at.ChainSeq), HeadHash: ConflictHead}
	case at.ChainSeq < cur.ChainSeq:
		return at
	}
	return cur
}

// RevokedKeys returns a copy of the revocation table: each revoked device key with its position.
func (s *Store) RevokedKeys() map[string]policy.RevokedKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.state.RevokedKeys)
}

// PinnedSigners returns the chains pinned by the verified machine policy: the current signers and the previous
// version's, deduplicated. They are the user chains the device-access self path of a key revocation is checked against
// (policy.Verifier.VerifyKeyRevocation), so a signer that a policy change has just dropped still counts.
func (s *Store) PinnedSigners() []policy.SignerChain {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []policy.SignerChain
	seen := map[policy.SignerChain]bool{}
	for _, sc := range append(slices.Clone(s.state.Signers), s.prev...) {
		if !seen[sc] {
			seen[sc] = true
			out = append(out, sc)
		}
	}
	return out
}

// IsLab reports whether the verified policy is a lab machine's. A lab machine belongs to the lab: its
// pinned signers hold owner rights only while they are current administrators (2026-12-08).
func (s *Store) IsLab() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.doc != nil && s.doc.Kind == KindLabMachine
}

// SetDirectory installs the directory used for role grants and the admin pseudo-grant.
func (s *Store) SetDirectory(d Directory) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dir = d
}

// VerifyRequester proves who sent a Noise handshake from the requester's device-link chain
// (PROTOCOL S6). links run from the chain root to the device; the last link carries the device's
// X25519 key, which must equal noiseStatic, the static key the handshake authenticated. Every
// signer is checked against revocations (revokedAtChainSeq) as policy.MachineState does. Nothing is
// trusted from the peer except these signed documents.
func (s *Store) VerifyRequester(links []policy.Envelope, noiseStatic []byte) (Requester, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doc == nil {
		return Requester{}, ErrNoPolicy
	}
	chain, last, err := s.replayLocked(links, false)
	if err != nil {
		return Requester{}, err
	}
	pinned, err := policy.DecodeBase64URL(last.NoiseKey)
	if err != nil || !bytes.Equal(pinned, noiseStatic) {
		return Requester{}, errors.New("device noise key does not match the handshake")
	}
	req := s.requesterLocked(chain.UserID, last.NewKey.KeyID, chain.Keys[0].ID)
	return s.machineRightsLocked(req, last.Kind == policy.KindMachine), nil
}

// VerifyTerminalRequester proves a browser terminal from a v2 requester proof (PROTOCOL.md 12.8, "Requester
// proof v2 (target side)") at now, for a new stream whose Noise handshake authenticated noiseStatic. In order:
// the chain replays from the links with this machine's revocations (it may end in an implicit Passkey root,
// trusted only through the terminal key or its delegation); the terminal key verifies against that chain; it
// names this machine; it may open a stream now; its Noise key is noiseStatic; and neither the key, its signer
// nor the Passkey behind a session key is revoked. The requester is the user with the terminal key as device
// key, and Owner and Admin follow the chain root as for any device of that chain (12.7 on lab machines).
func (s *Store) VerifyTerminalRequester(proof policy.RequesterProof, noiseStatic []byte, now time.Time) (Requester, policy.TerminalKey, error) {
	if proof.Terminal == nil {
		return Requester{}, policy.TerminalKey{}, errors.New("not a terminal proof")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doc == nil {
		return Requester{}, policy.TerminalKey{}, ErrNoPolicy
	}
	chain, _, err := s.replayLocked(proof.Links, true)
	if err != nil {
		return Requester{}, policy.TerminalKey{}, err
	}
	key, err := s.verifier.VerifyTerminalKey(*proof.Terminal, chain, proof.Delegation, now)
	if err != nil {
		return Requester{}, policy.TerminalKey{}, err
	}
	if key.MachineID != s.doc.MachineID {
		return Requester{}, policy.TerminalKey{}, errors.New("terminal key is for another machine")
	}
	if err := key.CanOpen(now); err != nil {
		return Requester{}, policy.TerminalKey{}, err
	}
	if !bytes.Equal(key.NoiseKey, noiseStatic) {
		return Requester{}, policy.TerminalKey{}, errors.New("terminal noise key does not match the handshake")
	}
	if err := s.terminalRevokedLocked(key); err != nil {
		return Requester{}, policy.TerminalKey{}, err
	}
	// A chain that is only an implicit Passkey root has no members: VerifyTerminalKey trusted that root as the
	// one Passkey candidate, so the Passkey that signed (the document or its delegation) is the root.
	var root string
	switch {
	case !chain.HasPendingRoot():
		root = chain.Keys[0].ID
	case key.DelegationKeyID != "":
		root = key.DelegationKeyID
	default:
		root = key.SignerKeyID
	}
	return s.requesterLocked(chain.UserID, key.Key.ID, root), key, nil
}

// TerminalKeyLive reports whether a stream opened with key may stay open at now: before its expiresAt, and
// with none of the key, its signer or the delegating Passkey revoked. The delegation expiring does not end it
// (PROTOCOL.md 12.8, "Delegation expiry").
func (s *Store) TerminalKeyLive(now time.Time, key policy.TerminalKey) error {
	if !now.Before(key.ExpiresAt) {
		return errors.New("terminal_key_expired")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.terminalRevokedLocked(key)
}

// terminalRevokedLocked refuses a terminal key when it, its signer or the Passkey that delegated its session
// key is revoked. The reason is a stable code.
func (s *Store) terminalRevokedLocked(key policy.TerminalKey) error {
	for _, id := range []string{key.Key.ID, key.SignerKeyID, key.DelegationKeyID} {
		if _, bad := s.state.RevokedKeys[id]; bad && id != "" {
			return errors.New("terminal_key_revoked")
		}
	}
	return nil
}

// replayLocked is replayLinksLocked for a login or a stream. A revoked chain root ends every chain it roots, whatever
// the position of the revocation: its devices were attested by that root, so neither may pass through it (H-8).
func (s *Store) replayLocked(links []policy.Envelope, allowPending bool) (policy.DeviceChain, policy.DeviceLink, error) {
	chain, last, err := s.replayLinksLocked(links, allowPending)
	if err != nil {
		return policy.DeviceChain{}, policy.DeviceLink{}, err
	}
	if len(chain.Keys) > 0 {
		if _, bad := s.state.RevokedKeys[chain.Keys[0].ID]; bad {
			return policy.DeviceChain{}, policy.DeviceLink{}, &policy.Error{Code: policy.CodeSignerRevoked, Detail: "chain root " + chain.Keys[0].ID + " is revoked"}
		}
	}
	return chain, last, nil
}

// replayLinksLocked replays a chain proof with this machine's revocations, as policy's replayState does: a link
// signed by a revoked key must sit below the key's revocation position, on the canonical chain. It returns the
// chain and the last link. allowPending keeps a proof that is only an implicit Passkey root (a terminal key or
// its delegation then decides whether that root is trusted); otherwise such a proof is refused.
func (s *Store) replayLinksLocked(links []policy.Envelope, allowPending bool) (policy.DeviceChain, policy.DeviceLink, error) {
	if len(links) == 0 || len(links) > policy.MaxChainLinks {
		return policy.DeviceChain{}, policy.DeviceLink{}, fmt.Errorf("chain proof must have 1 to %d links", policy.MaxChainLinks)
	}
	var chain policy.DeviceChain
	var last policy.DeviceLink
	signedRevoked := map[string]bool{}
	canonical := map[string]bool{}
	for i, link := range links {
		raw, err := policy.DecodeBase64URL(link.Payload)
		if err != nil {
			return policy.DeviceChain{}, policy.DeviceLink{}, fmt.Errorf("chain link %d: %w", i, err)
		}
		var head policy.DeviceLink
		if err := json.Unmarshal(raw, &head); err != nil {
			return policy.DeviceChain{}, policy.DeviceLink{}, fmt.Errorf("chain link %d: %w", i, err)
		}
		if i == 0 {
			chain = policy.NewDeviceChain(head.UserID)
		}
		for _, sig := range link.Signatures {
			if at, bad := s.state.RevokedKeys[sig.KeyID]; bad {
				if chain.Length >= at.ChainSeq {
					return policy.DeviceChain{}, policy.DeviceLink{}, fmt.Errorf("chain link %d: %w", i, &policy.Error{Code: policy.CodeSignerRevoked, Detail: "signed by a revoked key"})
				}
				signedRevoked[sig.KeyID] = true
			}
		}
		linked, next, err := chain.AcceptLink(link, s.verifier)
		if err != nil {
			return policy.DeviceChain{}, policy.DeviceLink{}, fmt.Errorf("chain link %d: %w", i, err)
		}
		chain, last = next, linked
		// A revoked key's position is canonical only when the replayed head at its chain length is the head the
		// revocation recorded (protocol v0.2.0 replayState). Recording it here is what refuses a fork.
		for id, at := range s.state.RevokedKeys {
			if at.ChainSeq == chain.Length && chain.HeadHash == at.HeadHash {
				canonical[id] = true
			}
		}
	}
	for id := range signedRevoked {
		if !canonical[id] {
			return policy.DeviceChain{}, policy.DeviceLink{}, fmt.Errorf("%w", &policy.Error{Code: policy.CodeRevokedSignerFork, Detail: "a link signed by revoked key " + id + " is not on the canonical chain"})
		}
	}
	if chain.HasPendingRoot() && !allowPending {
		return policy.DeviceChain{}, policy.DeviceLink{}, errors.New("passkey root is not followed by a link it signed")
	}
	return chain, last, nil
}

// ReplayChain replays a stream's chain proof against the current revocations and policy. Rechecks call it for every
// open stream, so a revoked signer, a revoked chain root or a fork closes the stream at once (H-8).
func (s *Store) ReplayChain(links []policy.Envelope) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doc == nil {
		return ErrNoPolicy
	}
	_, _, err := s.replayLocked(links, false)
	return err
}

// Refresh recomputes the rights of an already proven requester from the current policy and directory, with the
// same rules as VerifyRequester: Owner, Roles and Admin follow its chain root and user ID as of now. Rechecks call
// it on every open stream, so an administrator demoted in Portal loses root on that stream (PROTOCOL.md 12.7).
func (s *Store) Refresh(req Requester) Requester {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doc == nil {
		return Requester{UserID: req.UserID, DeviceKeyID: req.DeviceKeyID, RootKeyID: req.RootKeyID, Machine: req.Machine}
	}
	return s.machineRightsLocked(s.requesterLocked(req.UserID, req.DeviceKeyID, req.RootKeyID), req.Machine)
}

// machineRightsLocked marks a MACHINE-key requester. It keeps its owner's user ID and roles (grants) and, on a
// personal machine of that owner, Owner (Authorize limits it to declared services). It is never Admin, and on a lab
// machine never Owner, which there comes only from being an administrator. The caller holds s.mu.
func (s *Store) machineRightsLocked(req Requester, machine bool) Requester {
	req.Machine = machine
	if machine {
		req.Admin = false
		if s.doc == nil || s.doc.Kind == KindLabMachine {
			req.Owner = false
		}
	}
	return req
}

// requesterLocked is the requester for a device (or terminal key) of the chain that userID's root pins: Owner
// when that root is a pinned signer, Roles and Admin from the verified directory. Directory rights apply only when
// the root is one of the user's Passkeys in the directory: a chain that names a user ID with any other root (a
// self-made chain, for example) gets no roles and no administrator status.
func (s *Store) requesterLocked(userID, deviceKeyID, root string) Requester {
	// A chain whose root the directory no longer lists for the user (a reset) proves no identity: it has no owner,
	// role, administrator or grant rights, and a live stream from it is closed by the recheck.
	if s.chainRootReplacedLocked(userID, root) {
		return Requester{DeviceKeyID: deviceKeyID}
	}
	owner := false
	for _, sc := range s.state.Signers {
		if sc.UserID == userID && sc.RootKeyID == root {
			owner = true
		}
	}
	// A disabled user loses owner rights on every chain, even when the signed policy still pins it (M1).
	if owner && userDisabled(s.dir, userID) {
		owner = false
	}
	req := Requester{UserID: userID, DeviceKeyID: deviceKeyID, RootKeyID: root, Owner: owner}
	if s.dir != nil && s.dir.PasskeyBound(req.UserID, root) {
		if roles, ok := s.dir.Member(req.UserID); ok {
			req.Roles = roles
		}
	}
	// Administrator status is the one rule (adminRule): it binds the chain root.
	req.Admin = s.isAdminLocked(req.UserID, root)
	// A lab machine has no personal owner: a pinned signer keeps owner rights only while Portal's
	// verified directory still lists them as an administrator (fails closed without a fresh snapshot).
	if s.doc.Kind == KindLabMachine && !req.Admin {
		req.Owner = false
	}
	return req
}

// VerifyTarget checks one access entry for another machine (PROTOCOL S6). genesis must be that
// machine's version-1 policy, signed by the signer chains it pins, and noiseKeyId must name the
// Noise key the entry carries. An error refuses the entry; the mount is then not created.
func (s *Store) VerifyTarget(machineID string, genesis, noiseKey []byte) error {
	env, err := policy.DecodeEnvelope(genesis)
	if err != nil {
		return err
	}
	ap, err := s.verifier.VerifyGenesisBundle(env, nil)
	if err != nil {
		return fmt.Errorf("genesis policy: %w", err)
	}
	if ap.Genesis.MachineID != machineID {
		return errors.New("genesis policy is not the machine's")
	}
	if ap.Genesis.NoiseKeyID != policy.KeyIDFor(noiseKey) {
		return errors.New("noise key does not match the genesis noiseKeyId")
	}
	// A genesis that names the local owner must be signed by a chain root this daemon pinned for that owner. A
	// self-consistent genesis that merely claims the owner's user ID (signed by someone else's chain) is refused.
	return s.anchorGenesis(ap.Genesis)
}

func (s *Store) anchorGenesis(genesis policy.MachinePolicy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	owner := genesis.OwnerUserID
	if s.ownsLocally(owner) {
		if !s.pinnedSignerIn(genesis.Signers, owner) {
			return ErrGenesisOwnerMismatch
		}
		return nil
	}
	// Any other genesis is anchored by the directory: one of its signer chains must be a Passkey of its owner, or,
	// on a lab machine, of a current administrator (PROTOCOL.md 12.7). Without a fresh snapshot this fails closed.
	return s.anchorTargetLocked(genesis)
}

// ErrGenesisOwnerMismatch means a machine's genesis claims the local owner but is not signed by a chain root that
// the local policy pins for that owner.
var ErrGenesisOwnerMismatch = errors.New("genesis names the local owner but is not signed by the owner's pinned chain")

// ErrTargetDirectoryStale refuses a target genesis for a non-local owner while no fresh directory snapshot exists,
// so its signers cannot be anchored to Passkeys (fail closed).
var ErrTargetDirectoryStale = errors.New("target genesis needs a fresh directory snapshot to anchor its signers")

// ErrTargetUnanchored refuses a target genesis none of whose signer chains is a Passkey of its owner (or, for a lab
// machine, of a current administrator) in the fresh directory.
var ErrTargetUnanchored = errors.New("target genesis signers are not a Passkey of its owner or of a lab administrator")

// anchorTargetLocked requires a genesis signer chain whose root is a signing Passkey of that same signer's user, where
// the user is the genesis owner, or on a lab machine any current administrator. The caller holds s.mu.
func (s *Store) anchorTargetLocked(g policy.MachinePolicy) error {
	if s.dir == nil {
		return ErrTargetDirectoryStale
	}
	if _, fresh := s.dir.PasskeyKeyIDs(g.OwnerUserID); !fresh {
		return ErrTargetDirectoryStale
	}
	// The owner's passkey lookup above is fresh, so the same snapshot answers the administrator rule below.
	lab := g.Kind == KindLabMachine
	for _, sc := range g.Signers {
		if sc.UserID == g.OwnerUserID {
			if ids, fresh := s.dir.PasskeyKeyIDs(sc.UserID); fresh && slices.Contains(ids, sc.RootKeyID) && s.dir.ChainRootCurrent(sc.UserID, sc.RootKeyID) {
				return nil
			}
		}
		if lab && s.isAdminLocked(sc.UserID, sc.RootKeyID) {
			return nil
		}
	}
	return ErrTargetUnanchored
}

// ownsLocally reports whether userID is a signer the local policy pins (the owner of this person's machines).
func (s *Store) ownsLocally(userID string) bool {
	for _, sc := range s.state.Signers {
		if sc.UserID == userID {
			return true
		}
	}
	return false
}

// pinnedSignerIn reports whether the genesis signer set includes a chain the local policy pins for userID.
func (s *Store) pinnedSignerIn(signers []policy.SignerChain, userID string) bool {
	for _, sc := range signers {
		if sc.UserID != userID {
			continue
		}
		for _, pin := range s.state.Signers {
			if pin.UserID == userID && pin.RootKeyID == sc.RootKeyID {
				return true
			}
		}
	}
	return false
}

func findService(services []policy.Service, name string) (policy.Service, bool) {
	for _, s := range services {
		if s.Name == name {
			return s, true
		}
	}
	return policy.Service{}, false
}

func (s *Store) saveLocked() error {
	p := persisted{
		Version:                1,
		MachineID:              s.state.MachineID,
		MachineKeyID:           s.state.MachineKeyID,
		OwnerUserID:            s.state.OwnerUserID,
		PolicyVersion:          s.state.Version,
		HeadHash:               s.state.HeadHash,
		Signers:                slices.Clone(s.state.Signers),
		PrevSigners:            slices.Clone(s.prev),
		Envelope:               s.env,
		Revoked:                sortedKeys(s.state.Revoked),
		RevokedKeys:            maps.Clone(s.state.RevokedKeys),
		DisabledUsers:          sortedKeys(s.users),
		Removed:                s.removed,
		RevocationSeq:          s.revSeq,
		Reductions:             slices.Clone(s.reductions),
		ReductionSeq:           s.redSeq,
		ReductionsClearedBelow: s.clearedBelow,
	}
	if s.state.MachineKey.Public != nil {
		p.MachinePublicKey = policy.EncodeBase64URL(s.state.MachineKey.Public)
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	return fsutil.WriteFileDurable(s.path, data, 0o600)
}

func sortedKeys[M ~map[string]V, V any](m M) []string {
	return slices.Sorted(maps.Keys(m))
}

// checkReductionTarget enforces the target shape of each kind (PROTOCOL 12.1 U1-U4): kinds without a
// target must not carry one, service and route kinds need a name, and remove_grantee_account needs
// `<granteeUUID>:<account>`. An empty target would otherwise match every grant of its kind.
func checkReductionTarget(r Reduction) error {
	switch r.Kind {
	case "disable_ssh", "disable_portal_cert", "disable_admins", "disable_shared_server":
		if r.Target != "" {
			return fmt.Errorf("reduction %q takes no target", r.Kind)
		}
	case "remove_service", "unpublish_route":
		if r.Target == "" {
			return fmt.Errorf("reduction %q needs a service name", r.Kind)
		}
	case "remove_grantee_account":
		grantee, account, ok := strings.Cut(r.Target, ":")
		if !ok || grantee == "" || account == "" {
			return fmt.Errorf("reduction %q needs <granteeUUID>:<account>", r.Kind)
		}
	}
	return nil
}

// storedKind reads the kind of the machine-policy version held in a persisted envelope.
func storedKind(raw []byte) (string, error) {
	env, err := policy.DecodeEnvelope(raw)
	if err != nil {
		return "", err
	}
	payload, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		return "", err
	}
	doc, err := policy.MachinePolicyOf(payload)
	if err != nil {
		return "", err
	}
	return doc.Kind, nil
}
