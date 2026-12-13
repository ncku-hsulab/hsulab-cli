//go:build connect2

package mesh

import (
	"bytes"
	"context"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// exchangeInvite runs only after both transport bindings have been verified.
// The invite gates this discovery exchange, never the lifetime of the tunnel.
func (r *Runtime) exchangeInvite(ctx context.Context, local protocol.Binding, remote PeerStream, initiate bool) error {
	st, peer := remote.Stream, remote.Peer.Binding
	if ctx.Err() != nil || r.Handshake.GrantID == "" || !r.valid() {
		return errHandshake
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := st.SetDeadline(deadline); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() {
		if st.SetDeadline(time.Now()) != nil {
			_ = st.Close()
		}
	})
	var err error
	if initiate {
		err = r.readInvite(st, local, peer)
	} else {
		err = r.sendInvite(st, local, peer)
	}
	if !stop() || ctx.Err() != nil {
		return errHandshake
	}
	if err != nil {
		return err
	}
	now := time.Now()
	if !now.Before(deadline) || !local.Valid(now) || !peer.Valid(now) || !r.valid() {
		return errHandshake
	}
	return st.SetDeadline(time.Time{})
}

func (r *Runtime) sendInvite(st Stream, local, peer protocol.Binding) error {
	now := time.Now()
	until := now.Add(time.Minute)
	if local.Expires().Before(until) {
		until = local.Expires()
	}
	doc := docs.Invite{
		Type: docs.InviteType, Source: peer.Node(), Destination: local.Node(),
		GrantID: r.Handshake.GrantID, ExpiresAt: policy.NewTimestamp(until),
	}
	raw, err := jcs.Marshal(doc)
	if err != nil || !local.Valid(now) || !peer.Valid(now) || !r.valid() {
		return errHandshake
	}
	sig, err := policy.SignEd25519(r.Handshake.Local.Pin, r.Keys.Identity.Ed25519Private, raw)
	if err != nil {
		return err
	}
	frame, err := policy.NewEnvelope(raw, sig).Canonical()
	if err != nil || len(frame) > maxCandidateFrame {
		return errHandshake
	}
	return protocol.WriteDatagram(st, frame)
}

func (r *Runtime) readInvite(st Stream, local, peer protocol.Binding) error {
	frame, err := protocol.ReadDatagram(st, make([]byte, maxCandidateFrame))
	if err != nil {
		return err
	}
	env, err := policy.DecodeEnvelope(frame)
	if err != nil || len(env.Signatures) != 1 || len(env.Chains) != 0 {
		return errHandshake
	}
	raw, err := env.Canonical()
	if err != nil || !bytes.Equal(raw, frame) {
		return errHandshake
	}
	now := time.Now()
	doc, err := docs.VerifyInvite(env, r.Handshake.Remote.Pin, peer, local.Node(), r.Handshake.GrantID, now)
	if err != nil || doc.ExpiresAt.After(now.Add(2*time.Minute)) {
		return errHandshake
	}
	return nil
}
