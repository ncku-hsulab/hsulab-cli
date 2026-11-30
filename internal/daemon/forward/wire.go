package forward

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"

	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// maxHeader bounds a StreamHeader. Headers carry a service name, IDs and a grant ID.
const maxHeader = 16 << 10

// maxProof bounds a requester's chain proof: at most policy.MaxChainLinks envelopes.
const maxProof = 256 << 10

// WriteHeader writes the StreamHeader that opens a data stream: uint32 big-endian length, then
// the protobuf bytes. The header is sent in the clear; the Noise prologue binds it (see Prologue).
func WriteHeader(w io.Writer, h *controlv1.StreamHeader) error {
	data, err := proto.Marshal(h)
	if err != nil {
		return err
	}
	if len(data) > maxHeader {
		return fmt.Errorf("stream header of %d bytes exceeds %d", len(data), maxHeader)
	}
	buf := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(buf, uint32(len(data))) //nolint:gosec // bounded by maxHeader above
	copy(buf[4:], data)
	_, err = w.Write(buf)
	return err
}

// ReadHeader reads one StreamHeader.
func ReadHeader(r io.Reader) (*controlv1.StreamHeader, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > maxHeader {
		return nil, fmt.Errorf("stream header of %d bytes exceeds %d", n, maxHeader)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	h := &controlv1.StreamHeader{}
	if err := proto.Unmarshal(buf, h); err != nil {
		return nil, fmt.Errorf("decode stream header: %w", err)
	}
	return h, nil
}

// Prologue is the byte string both ends bind into the Noise handshake. It is the canonical
// encoding of the header without target_machine_id: the relay strips that field before the
// target sees the header, and the relay overwrites requester from the authenticated session.
// Deterministic marshaling makes both ends produce the same bytes from the same fields.
func Prologue(h *controlv1.StreamHeader) ([]byte, error) {
	c := proto.Clone(h).(*controlv1.StreamHeader) //nolint:forcetypeassert // Clone of a StreamHeader is a StreamHeader
	c.TargetMachineId = ""
	return proto.MarshalOptions{Deterministic: true}.Marshal(c)
}

// WriteProof writes the requester's chain proof (device-link envelopes from the chain root to the
// device) right after the header, before the Noise handshake: uint32 big-endian length, then JSON.
// The proof is public signed material. The target does not trust it by itself: VerifyRequester
// requires the proof's device noiseKey to equal the static key that the handshake authenticates.
func WriteProof(w io.Writer, links []policy.Envelope) error {
	data, err := json.Marshal(links)
	if err != nil {
		return err
	}
	if len(data) > maxProof {
		return fmt.Errorf("chain proof of %d bytes exceeds %d", len(data), maxProof)
	}
	buf := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(buf, uint32(len(data))) //nolint:gosec // bounded by maxProof above
	copy(buf[4:], data)
	_, err = w.Write(buf)
	return err
}

// ReadProof reads one chain proof written by WriteProof. Unknown JSON fields are refused.
func ReadProof(r io.Reader) ([]policy.Envelope, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > maxProof {
		return nil, fmt.Errorf("chain proof of %d bytes exceeds %d", n, maxProof)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(buf))
	dec.DisallowUnknownFields()
	var links []policy.Envelope
	if err := dec.Decode(&links); err != nil {
		return nil, fmt.Errorf("decode chain proof: %w", err)
	}
	return links, nil
}
