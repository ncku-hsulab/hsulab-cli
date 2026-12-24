//go:build connect2 && darwin

package mesh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var utunName = regexp.MustCompile(`^utun[0-9]+$`)

func macDNSConfig(iface string, port uint16) (string, string, error) {
	if !utunName.MatchString(iface) || port == 0 {
		return "", "", errors.New("invalid DNS interface or port")
	}
	key := "State:/Network/Service/hsulab-connect-" + iface + "/DNS"
	return key, fmt.Sprintf(`d.init
d.add ServerAddresses * 127.0.0.1
d.add ServerPort # %d
d.add SupplementalMatchDomains * hsulab.internal
d.add SearchDomains * hsulab.internal
d.add InterfaceName %s
add %s temporary
`, port, iface, key), nil
}

// Use a temporary SystemConfiguration entry owned by the scutil session.
// The stdin pipe closes even on a daemon crash. No persistent resolver file,
// default nameserver, network service or pre-existing state is changed.
func MacDNS(ctx context.Context, iface string, lookup func(string) netip.Addr) error {
	if _, err := os.Lstat("/etc/resolver/hsulab.internal"); !errors.Is(err, os.ErrNotExist) {
		return errors.New("existing hsulab.internal resolver or inaccessible resolver directory")
	}
	return serveDNS(ctx, netip.MustParseAddr("127.0.0.1"), lookup, func(ctx context.Context, port uint16) error {
		key, script, err := macDNSConfig(iface, port)
		if err != nil {
			return err
		}
		session, cancel := context.WithCancel(ctx)
		defer cancel()
		cmd := exec.CommandContext(session, "/usr/sbin/scutil")
		input, err := cmd.StdinPipe()
		if err != nil {
			return err
		}
		defer input.Close()
		if err = cmd.Start(); err != nil {
			return err
		}
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		defer func() { cancel(); <-done }()
		if _, err = io.WriteString(input, script); err != nil {
			return err
		}
		verify, stop := context.WithTimeout(ctx, 2*time.Second)
		defer stop()
		for {
			check := exec.CommandContext(verify, "/usr/sbin/scutil")
			check.Stdin = strings.NewReader("show " + key + "\n")
			out, e := check.Output()
			if e == nil && strings.Contains(string(out), fmt.Sprintf("ServerPort : %d\n", port)) && strings.Contains(string(out), "hsulab.internal") && strings.Contains(string(out), "127.0.0.1") {
				break
			}
			select {
			case <-verify.Done():
				return errors.New("temporary DNS registration failed")
			case <-time.After(100 * time.Millisecond):
			}
		}
		select {
		case <-done:
			if ctx.Err() == nil {
				return errors.New("temporary resolver session ended")
			}
		case <-ctx.Done():
		}
		return nil
	})
}
