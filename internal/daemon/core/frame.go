package core

import (
	"encoding/binary"
	"fmt"
	"io"

	"google.golang.org/protobuf/proto"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// MaxFrame is the largest control frame accepted, read or written, in bytes. Administrator roster and policy envelopes can
// carry up to 8 chain proofs of 1024 links each, so a roster frame may reach several MiB; 16 MiB leaves room above that.
// It is the one control-frame limit: the reader checks the length before it allocates.
const MaxFrame = 16 << 20

// WriteFrame writes one length-prefixed Envelope (uint32 big-endian length, then protobuf bytes).
func WriteFrame(w io.Writer, env *controlv1.Envelope) error {
	data, err := proto.Marshal(env)
	if err != nil {
		return err
	}
	if len(data) > MaxFrame {
		return fmt.Errorf("frame of %d bytes exceeds %d", len(data), MaxFrame)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data))) //nolint:gosec // length is bounded by MaxFrame above
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// ReadFrame reads one length-prefixed Envelope.
func ReadFrame(r io.Reader) (*controlv1.Envelope, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > MaxFrame {
		return nil, fmt.Errorf("frame of %d bytes exceeds %d", n, MaxFrame)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	env := &controlv1.Envelope{}
	if err := proto.Unmarshal(buf, env); err != nil {
		return nil, fmt.Errorf("decode frame: %w", err)
	}
	return env, nil
}
