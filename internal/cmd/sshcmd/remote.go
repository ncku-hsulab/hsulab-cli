package sshcmd

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// Machine is what the SSH commands need to know about one machine.
type Machine struct {
	ID   string
	Name string
	// GrantID is "owner", "admin" or a grant ID: the grant the tunnel names. Required for the tunnel.
	GrantID string
	// NoiseKey is the machine's pinned X25519 key (verified against the genesis policy).
	NoiseKey []byte
	// MachineKey is the machine's Ed25519 public key, checked against GenesisKeyID before any host
	// key is trusted.
	MachineKey   ed25519.PublicKey
	GenesisKeyID string
	// PortalCert is the policy's ssh.portalCert: when false, no certificate is ever requested.
	PortalCert bool
	// SharedServer is true when the signed policy turns shared-server mode on, and MappedAccounts are
	// the accounts the account map gives the caller's grantees (PROTOCOL 12.1a, confirmation).
	SharedServer   bool
	MappedAccounts []string

	// What the preflight reads (Connect's MachineDetail): whether the machine is online, its operating
	// system, whether the person owns it, whether their access includes SSH, whether the signed policy
	// turns SSH on, and the reductions in force (for example disable_ssh).
	Online     bool
	OS         string
	Mine       bool
	Disabled   bool
	CanSSH     bool
	SSHEnabled bool
	Reductions []string
	// OwnerUnmapped is true when the person owns the machine and its account map gives them no account,
	// so Connect issues them no certificate (no_principals).
	OwnerUnmapped bool
}

// SSHOff reports whether SSH through Connect is off for the machine: by its signed policy or by a
// reduction.
func (m Machine) SSHOff() bool {
	return !m.SSHEnabled || contains(m.Reductions, "disable_ssh")
}

// PortalCertOn reports whether Portal-certificate login is offered: on in the policy and not reduced.
func (m Machine) PortalCertOn() bool {
	return m.PortalCert && !m.SSHOff() && !contains(m.Reductions, "disable_portal_cert")
}

// AccountRemote is the optional shared-server part of Connect (PROTOCOL 12.1a). A Remote that does
// not implement it simply never asks for an account confirmation.
type AccountRemote interface {
	// LedgerAccounts lists the accounts hsulabd created on the machine.
	LedgerAccounts(ctx context.Context, machineID string) ([]string, error)
	// ConfirmAccount creates the confirmation for account and returns its ID. With pending the account is
	// created only after the same person approves it on the dashboard; otherwise Connect relays it at once.
	ConfirmAccount(ctx context.Context, machineID, account string, pending bool) (string, error)
	// ConfirmationStatus reads one confirmation: its status and, when refused, a stable code.
	ConfirmationStatus(ctx context.Context, machineID, confirmationID string) (status, code string, err error)
}

// Certificate is a short-lived user certificate issued by Connect (8 hours).
type Certificate struct {
	Line        string
	ValidBefore time.Time
	// Principals are the local accounts the certificate may log in as.
	Principals []string
}

// MachineRef is one machine in the person's list: the machines setup and status check.
type MachineRef struct {
	Name   string
	CanSSH bool
}

// Refusal is a Connect answer that the request is not allowed or not offered, for example when
// Portal-certificate login is off for the machine. ensure treats it as "do nothing".
type Refusal struct {
	Status int
	Code   string
}

func (r *Refusal) Error() string { return fmt.Sprintf("refused: %s (%d)", r.Code, r.Status) }

// refusalCode returns the stable code of a Connect refusal, or "" for other errors.
func refusalCode(err error) string {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	return ""
}

// RateLimited is a Connect 429. ssh runs `hsulab ssh cert --ensure` on every connection, so a rate limit is
// a silent fallback to the normal keys: it is logged in debug mode only and never reaches the terminal.
type RateLimited struct {
	Status int
}

func (r *RateLimited) Error() string { return fmt.Sprintf("rate limited (%d)", r.Status) }

// Remote is what the SSH commands read from HsuLab Connect. Every call uses the signed-in person's
// Connect token; the production implementation is in connect.go.
type Remote interface {
	// Resolve finds a machine by name among the machines the person can reach.
	Resolve(ctx context.Context, name string) (Machine, error)
	// List returns the machines the person owns or that are shared with them.
	List(ctx context.Context) ([]MachineRef, error)
	// HostKeys returns the signed host-keys document of a machine (canonical envelope bytes).
	HostKeys(ctx context.Context, machineID string) ([]byte, error)
	// SignCert asks for a certificate for publicKey (an OpenSSH line) on machineID.
	SignCert(ctx context.Context, machineID, publicKey string) (Certificate, error)
	// Chain returns the signed-in person's device-link proof for the CLI device key keyID, and the
	// user ID it belongs to (PROTOCOL section 12.1, S6 requester proof).
	Chain(ctx context.Context, keyID string) (userID string, links []policy.Envelope, err error)
}

// Device is this computer's CLI device key: the Noise static key and the TLS client identity the
// relay pins. The private keys never leave the device.
type Device interface {
	KeyID() string
	Noise() noise.Keypair
	TLSConfig(now time.Time) (*tls.Config, error)
}

// isRefusal reports whether err is a Connect refusal.
func isRefusal(err error) bool {
	var r *Refusal
	return errors.As(err, &r)
}

// isRateLimited reports whether err is a 429: from Connect, or from the Portal when it issues the
// Connect token.
func isRateLimited(err error) bool {
	var r *RateLimited
	if errors.As(err, &r) {
		return true
	}
	var ce *clierr.Error
	return errors.As(err, &ce) && ce.Exit == clierr.ExitRateLimited
}
