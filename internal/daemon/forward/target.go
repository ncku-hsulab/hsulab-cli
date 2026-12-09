package forward

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// headerDeadline bounds how long an accepted stream may take to send its header and handshake.
const headerDeadline = 10 * time.Second

// splice is one spliced FORWARD stream on the target side, kept so Recheck can close it.
type splice struct {
	req    policystore.Requester
	target policystore.Target
	kind   policystore.Kind
	local  net.Conn
	// peer is the noise connection for FORWARD and SSH, and the relay stream itself for HTTP_ROUTE.
	peer io.Closer
	// terminal is the browser terminal key of an SSH stream opened with a v2 proof, nil otherwise.
	terminal *policy.TerminalKey
	// release forgets the SSH tunnel in the tunnel table. It runs before the sshd connection closes.
	release func()
	// links is the chain proof the stream was opened with. Rechecks replay it against current revocations (H-8).
	links []policy.Envelope
	once  sync.Once
}

// kill closes both ends; the copy loops end and the splice goes away. The tunnel is forgotten first, so
// the sshd port it used is never free while the table still lists it.
func (s *splice) kill() {
	s.once.Do(func() {
		if s.release != nil {
			s.release()
		}
		_ = s.local.Close()
		_ = s.peer.Close()
	})
}

// serveTarget answers one FORWARD stream from the relay. The order is fixed: read the header and
// the requester's chain proof, run the Noise responder, and inside the handshake (before the
// responder answers) prove the requester from its chain, check it against the header and the
// policy for the exact grant; then dial the loopback service and splice. A refusal at any step
// closes the stream without data. A browser terminal's v2 proof opens SSH only (PROTOCOL.md 12.8).
func (m *Manager) serveTarget(ctx context.Context, st transport.Stream) {
	_ = st.SetDeadline(time.Now().Add(headerDeadline))
	hdr, err := clientstream.ReadHeader(st)
	if err != nil || (hdr.GetKind() != controlv1.StreamHeader_KIND_FORWARD && hdr.GetKind() != controlv1.StreamHeader_KIND_SSH && hdr.GetKind() != controlv1.StreamHeader_KIND_HTTP_ROUTE) {
		_ = st.Close()
		return
	}
	if hdr.GetKind() == controlv1.StreamHeader_KIND_HTTP_ROUTE {
		m.serveHTTPRoute(ctx, st, hdr)
		return
	}
	proof, err := readRequesterProof(st)
	if err != nil {
		_ = st.Close()
		return
	}
	if proof.Terminal != nil && hdr.GetKind() != controlv1.StreamHeader_KIND_SSH {
		m.cfg.Log.Info("terminal key refused", "kind", hdr.GetKind().String(), "reason", "terminal_ssh_only")
		_ = st.Close()
		return
	}
	prologue, err := clientstream.Prologue(hdr)
	if err != nil {
		_ = st.Close()
		return
	}
	if hdr.GetKind() == controlv1.StreamHeader_KIND_SSH {
		m.serveSSH(ctx, st, hdr, proof, prologue)
		return
	}
	target := policystore.Target{Service: hdr.GetService(), Port: int(hdr.GetPort()), GrantID: hdr.GetGrantId()}
	var requester policystore.Requester
	authorize := func(static []byte) error {
		req, err := m.cfg.Policy.VerifyRequester(proof.Links, static)
		if err != nil {
			return err
		}
		claimed := hdr.GetRequester()
		if claimed == nil || req.DeviceKeyID != claimed.GetDeviceKeyId() || req.UserID != claimed.GetUserId() {
			return errors.New("requester does not match the chain proof")
		}
		d := m.cfg.Policy.Authorize(m.nowFunc(), req, policystore.KindForward, target)
		if !d.Allowed {
			return fmt.Errorf("policy: %s", d.Reason)
		}
		requester = req
		return nil
	}
	conn, err := noise.Respond(ctx, st, m.self().Noise, prologue, authorize)
	if err != nil {
		m.cfg.Log.Info("forward rejected", "service", target.Service, "port", target.Port, "reason", rejectReason(err))
		_ = st.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})

	local, err := m.dialFn(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(target.Port)))
	if err != nil {
		m.cfg.Log.Info("forward target not listening", "port", target.Port)
		_ = conn.Close()
		return
	}
	sp := &splice{req: requester, target: target, kind: policystore.KindForward, local: local, peer: conn, links: proof.Links}
	m.spMu.Lock()
	m.splices[sp] = struct{}{}
	m.spMu.Unlock()
	m.active.Add(1)
	defer func() {
		m.active.Add(-1)
		m.spMu.Lock()
		delete(m.splices, sp)
		m.spMu.Unlock()
	}()
	// A policy change between the handshake and the dial is caught by the next Recheck.
	spliceDuplex(asDuplex(local), conn)
	sp.kill()
}

// readRequesterProof reads the proof frame after the StreamHeader (PROTOCOL.md 12.8, "Proof readers"): a v1
// array leniently as before (clientstream.ReadProof, for current CLIs), a v2 object strictly
// (policy.ParseRequesterProof).
func readRequesterProof(r io.Reader) (policy.RequesterProof, error) {
	var frame bytes.Buffer
	links, err := clientstream.ReadProof(io.TeeReader(r, &frame))
	if err == nil {
		return policy.RequesterProof{Links: links}, nil
	}
	// ReadProof reads the whole frame (uint32 length, then JSON) before it decodes the array, so a v2 object
	// fails only in decoding, with the complete frame recorded.
	raw := frame.Bytes()
	if len(raw) < 4 || int64(len(raw)-4) != int64(binary.BigEndian.Uint32(raw)) {
		return policy.RequesterProof{}, err
	}
	if body := bytes.TrimLeft(raw[4:], " \t\r\n"); len(body) == 0 || body[0] != '{' {
		return policy.RequesterProof{}, err
	}
	return policy.ParseRequesterProof(raw[4:])
}

// rejectReason keeps log lines to stable codes; peer-supplied text never reaches the log.
func rejectReason(err error) string {
	switch {
	case errors.Is(err, noise.ErrRefused):
		return "refused"
	case errors.Is(err, noise.ErrHandshake):
		return "handshake"
	}
	return "error"
}

// duplex is a connection that can half-close its write side.
type duplex interface {
	io.ReadWriteCloser
	CloseWrite() error
}

// spliceDuplex copies in both directions until both ends finish, then closes both. A half-close
// from one side is forwarded to the other, so request-response protocols end cleanly.
func spliceDuplex(a, b duplex) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		_ = b.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		_ = a.CloseWrite()
	}()
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

// asDuplex gives a plain net.Conn the CloseWrite that spliceDuplex needs. TCP connections half-close
// for real; any other connection is closed completely.
func asDuplex(c net.Conn) duplex {
	if tc, ok := c.(*net.TCPConn); ok {
		return tc
	}
	return closeWriter{c}
}

type closeWriter struct{ net.Conn }

func (c closeWriter) CloseWrite() error { return c.Close() }

var _ duplex = (*noise.Conn)(nil)
