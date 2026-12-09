package core

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// rosterFrame returns an AdminRoster envelope whose single version is size bytes long.
func rosterFrame(size int) *controlv1.Envelope {
	return &controlv1.Envelope{Body: &controlv1.Envelope_AdminRoster{AdminRoster: &controlv1.AdminRoster{
		Versions: [][]byte{bytes.Repeat([]byte{'x'}, size)},
	}}}
}

// A roster frame of about 4 MiB (8 proofs of 1024 links) is written and read back.
func TestRosterFrameOfFourMiBIsAccepted(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, rosterFrame(4<<20)); err != nil {
		t.Fatalf("writing a 4 MiB roster frame: %v", err)
	}
	env, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("reading a 4 MiB roster frame: %v", err)
	}
	if got := len(env.GetAdminRoster().GetVersions()[0]); got != 4<<20 {
		t.Fatalf("roster version of %d bytes came back, want %d", got, 4<<20)
	}
}

// A frame longer than MaxFrame is refused when written.
func TestFrameOverMaxIsRefusedOnWrite(t *testing.T) {
	var buf bytes.Buffer
	err := WriteFrame(&buf, rosterFrame(MaxFrame+1024))
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("writing a frame over %d bytes: err %v, want refusal", MaxFrame, err)
	}
}

// A header that declares a length over MaxFrame is refused before any payload is read or allocated.
func TestFrameOverMaxIsRefusedOnRead(t *testing.T) {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], MaxFrame+1)
	_, err := ReadFrame(bytes.NewReader(hdr[:]))
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("reading a header of %d bytes: err %v, want refusal", MaxFrame+1, err)
	}
}

func TestMaxFrameIsSixteenMiB(t *testing.T) {
	if MaxFrame != 16<<20 {
		t.Fatalf("MaxFrame = %d, want 16 MiB", MaxFrame)
	}
}
