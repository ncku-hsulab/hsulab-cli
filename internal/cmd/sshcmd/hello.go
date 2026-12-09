package sshcmd

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"runtime"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/core"
)

// relayHello makes a CLI session admissible to the relay (PROTOCOL.md 8.3). The relay takes the first
// stream a carrier opens as the control stream and needs Hello on it before any data stream; a CLI that
// tunnels without a daemon (`hsulab connect ssh proxy` with no hsulabd) must send it too. The relay then answers
// Welcome, and pings on the control stream are answered until the session ends.
func relayHello(ctx context.Context, sess transport.Session) error {
	ctrl, err := sess.OpenStream(ctx)
	if err != nil {
		return err
	}
	pathID := make([]byte, 16)
	if _, err := rand.Read(pathID); err != nil {
		_ = ctrl.Close()
		return err
	}
	hello := &controlv1.Envelope{Body: &controlv1.Envelope_Hello{Hello: &controlv1.Hello{
		ProtoVersion: core.ProtoVersion,
		Kind:         controlv1.ClientKind_CLIENT_KIND_CLI,
		Os:           runtime.GOOS,
		Transport:    transportKind(sess.Kind()),
		PathId:       pathID,
	}}}
	if err := core.WriteFrame(ctrl, hello); err != nil {
		_ = ctrl.Close()
		return err
	}
	_ = ctrl.SetDeadline(time.Now().Add(10 * time.Second))
	env, err := core.ReadFrame(ctrl)
	_ = ctrl.SetDeadline(time.Time{})
	if err != nil {
		_ = ctrl.Close()
		return err
	}
	if env.GetWelcome() == nil {
		_ = ctrl.Close()
		if g := env.GetGoodbye(); g != nil {
			return fmt.Errorf("relay said goodbye: %s", g.GetReason())
		}
		return errors.New("relay did not answer Hello with Welcome")
	}
	go answerPings(ctrl)
	return nil
}

// answerPings replies to the relay's pings until the control stream ends. It is the only writer after Hello.
func answerPings(ctrl transport.Stream) {
	defer func() { _ = ctrl.Close() }()
	for {
		env, err := core.ReadFrame(ctrl)
		if err != nil {
			return
		}
		if p := env.GetPing(); p != nil {
			if err := core.WriteFrame(ctrl, &controlv1.Envelope{Body: &controlv1.Envelope_Pong{Pong: &controlv1.Pong{Nonce: p.GetNonce()}}}); err != nil {
				return
			}
		}
	}
}

func transportKind(k transport.Kind) controlv1.Transport {
	switch k {
	case transport.KindQUIC:
		return controlv1.Transport_TRANSPORT_QUIC
	case transport.KindTCP:
		return controlv1.Transport_TRANSPORT_TCP
	case transport.KindWS, transport.KindWSTunnel:
		return controlv1.Transport_TRANSPORT_WS
	}
	return controlv1.Transport_TRANSPORT_UNSPECIFIED
}
