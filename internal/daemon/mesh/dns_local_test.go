//go:build connect2

package mesh

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestMeshDNSLoopbackOnly(t *testing.T) {
	for _, at := range []string{"0.0.0.0", "10.77.5.3", "::1"} {
		if err := serveDNS(t.Context(), netip.MustParseAddr(at), nil, func(context.Context, uint16) error { return nil }); err == nil {
			t.Fatal("listened on", at)
		}
	}
}

func TestMeshDNSLoopback(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	ready := make(chan uint16, 1)
	done := make(chan error, 1)
	go func() {
		done <- serveDNS(ctx, netip.MustParseAddr("127.0.0.1"), func(s string) netip.Addr {
			if s == "server" {
				return netip.MustParseAddr("10.77.5.3")
			}
			return netip.Addr{}
		}, func(ctx context.Context, port uint16) error {
			ready <- port
			<-ctx.Done()
			return nil
		})
	}()
	var dst string
	select {
	case port := <-ready:
		dst = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port).String()
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	d := net.Dialer{}
	for _, network := range []string{"udp4", "tcp4"} {
		c, err := d.DialContext(ctx, network, dst)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		deadline, _ := ctx.Deadline()
		_ = c.SetDeadline(deadline)
		for name, code := range map[string]dnsmessage.RCode{"server.hsulab.internal.": dnsmessage.RCodeSuccess, "private.hsulab.internal.": dnsmessage.RCodeNameError, "server.example.": dnsmessage.RCodeRefused} {
			msg := dnsmessage.Message{Header: dnsmessage.Header{ID: 37}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
			q, err := msg.Pack()
			if err != nil {
				t.Fatal(err)
			}
			if network == "tcp4" {
				q = append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
			}
			if _, err = c.Write(q); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 512)
			if network == "tcp4" {
				if _, err = io.ReadFull(c, buf[:2]); err != nil {
					t.Fatal(err)
				}
				buf = buf[:binary.BigEndian.Uint16(buf[:2])]
				_, err = io.ReadFull(c, buf)
			} else {
				var n int
				n, err = c.Read(buf)
				buf = buf[:n]
			}
			var got dnsmessage.Message
			if err != nil || got.Unpack(buf) != nil || got.ID != 37 || got.RCode != code || (len(got.Answers) == 1) != (code == dnsmessage.RCodeSuccess) {
				t.Fatalf("%s %s: %v %v", network, name, got, err)
			}
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("resolver did not close with active client")
	}
	if c, e := d.DialContext(t.Context(), "tcp4", dst); e == nil {
		c.Close()
		t.Fatal("resolver still listening")
	}
}

// A fixed DNS endpoint must not be published when either transport is already in use.
func TestMeshDNSOccupiedPort(t *testing.T) {
	for _, network := range []string{"udp4", "tcp4"} {
		t.Run(network, func(t *testing.T) {
			var lc net.ListenConfig
			var addr string
			if network == "udp4" {
				c, err := lc.ListenPacket(t.Context(), network, "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				addr = c.LocalAddr().String()
			} else {
				l, err := lc.Listen(t.Context(), network, "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer l.Close()
				addr = l.Addr().String()
			}
			err := serveDNSAt(t.Context(), net.ListenConfig{}, netip.MustParseAddrPort(addr), nil, func(context.Context, uint16) error {
				t.Fatal("published a partially bound listener")
				return nil
			})
			if err == nil {
				t.Fatal("occupied endpoint accepted")
			}
		})
	}
}
