//go:build darwin

package localapi

import "golang.org/x/sys/unix"

// LOCAL_PEERCRED returns the xucred of the peer; the uid is the effective uid (getpeereid).
func peerCredential(fd int) (int, error) {
	cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return 0, err
	}
	return int(cred.Uid), nil
}
