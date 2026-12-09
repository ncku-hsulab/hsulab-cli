//go:build !linux

package forward

import "net"

// peerUID cannot know the account outside Linux (see localPeerAllowed): the account is reported unknown.
func peerUID(net.Conn) (int, bool, error) { return 0, false, nil }
