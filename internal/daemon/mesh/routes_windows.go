//go:build connect2 && windows

package mesh

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// x/sys supplies the IP Helper structs and read functions. Resolve the
// corresponding write operations only from the Windows system directory.
var ipHelper = windows.NewLazySystemDLL("iphlpapi.dll")

func changeWindowsRow(name string, row unsafe.Pointer) error {
	proc := ipHelper.NewProc(name)
	if err := proc.Find(); err != nil {
		return err
	}
	// NETIO_STATUS is the return value, not the last-error register.
	if rc, _, _ := proc.Call(uintptr(row)); rc != 0 {
		return fmt.Errorf("%s: %w", name, windows.Errno(rc))
	}
	return nil
}

// RawSockaddrInet is the Windows SOCKADDR_INET union.
func windowsAddr(ip netip.Addr) windows.RawSockaddrInet {
	var raw windows.RawSockaddrInet
	if ip.Is4() {
		*(*windows.RawSockaddrInet4)(unsafe.Pointer(&raw)) = windows.RawSockaddrInet4{Family: windows.AF_INET, Addr: ip.As4()}
	} else {
		*(*windows.RawSockaddrInet6)(unsafe.Pointer(&raw)) = windows.RawSockaddrInet6{Family: windows.AF_INET6, Addr: ip.As16()}
	}
	return raw
}

func windowsPrefix(dst windows.IpAddressPrefix) netip.Prefix {
	switch dst.Prefix.Family {
	case windows.AF_INET:
		raw := (*windows.RawSockaddrInet4)(unsafe.Pointer(&dst.Prefix))
		return netip.PrefixFrom(netip.AddrFrom4(raw.Addr), int(dst.PrefixLength))
	case windows.AF_INET6:
		raw := (*windows.RawSockaddrInet6)(unsafe.Pointer(&dst.Prefix))
		return netip.PrefixFrom(netip.AddrFrom16(raw.Addr), int(dst.PrefixLength))
	default:
		return netip.Prefix{}
	}
}

func checkWindowsRoute(ip netip.Addr) error {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windowsAddr(ip).Family, &table); err != nil {
		return err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	for _, route := range table.Rows() {
		if prefix := windowsPrefix(route.DestinationPrefix); prefix.Bits() > 0 && prefix.Contains(ip) {
			return fmt.Errorf("existing route %s covers %s, refusing to replace it", prefix, ip)
		}
	}
	return nil
}

func configureWindowsAddress(ctx context.Context, luid uint64, ip netip.Addr, mtu uint32) error {
	raw := windowsAddr(ip)
	iface := windows.MibIpInterfaceRow{InterfaceLuid: luid, Family: raw.Family}
	if err := windows.GetIpInterfaceEntry(&iface); err != nil {
		return err
	}
	iface.NlMtu = mtu
	iface.SitePrefixLength = 0
	iface.ForwardingEnabled = 0
	iface.DisableDefaultRoutes = 1
	if err := changeWindowsRow("SetIpInterfaceEntry", unsafe.Pointer(&iface)); err != nil {
		return err
	}
	row := windows.MibUnicastIpAddressRow{
		Address:       *(*windows.RawSockaddrInet6)(unsafe.Pointer(&raw)),
		InterfaceLuid: luid, PrefixOrigin: windows.IpPrefixOriginManual, SuffixOrigin: windows.IpSuffixOriginManual,
		ValidLifetime: ^uint32(0), PreferredLifetime: ^uint32(0), OnLinkPrefixLength: uint8(ip.BitLen()),
	}
	if err := changeWindowsRow("CreateUnicastIpAddressEntry", unsafe.Pointer(&row)); err != nil {
		return err
	}
	// Wait for duplicate address detection before reporting readiness.
	poll := time.NewTicker(50 * time.Millisecond)
	defer poll.Stop()
	for {
		if err := windows.GetUnicastIpAddressEntry(&row); err != nil {
			return err
		}
		switch row.DadState {
		case windows.IpDadStatePreferred:
			return nil
		case windows.IpDadStateInvalid, windows.IpDadStateDuplicate:
			return errors.New("Windows rejected mesh address")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-poll.C:
		}
	}
}

func windowsRouteRow(luid uint64, dst netip.Addr) windows.MibIpForwardRow2 {
	raw := windowsAddr(dst)
	return windows.MibIpForwardRow2{
		InterfaceLuid:     luid,
		DestinationPrefix: windows.IpAddressPrefix{Prefix: raw, PrefixLength: uint8(dst.BitLen())},
		NextHop:           windows.RawSockaddrInet{Family: raw.Family},
		ValidLifetime:     ^uint32(0), PreferredLifetime: ^uint32(0), Protocol: windows.MIB_IPPROTO_NETMGMT,
	}
}

func windowsHostRoute(luid uint64, dst netip.Addr, remove bool) error {
	row := windowsRouteRow(luid, dst)
	if remove {
		err := changeWindowsRow("DeleteIpForwardEntry2", unsafe.Pointer(&row))
		if errors.Is(err, windows.ERROR_NOT_FOUND) {
			return nil
		}
		return err
	}
	return changeWindowsRow("CreateIpForwardEntry2", unsafe.Pointer(&row))
}

func waitWindowsDetach(luid uint64, addr netip.Addr) error {
	until := time.Now().Add(2 * time.Second)
	for {
		row := windows.MibIpInterfaceRow{InterfaceLuid: luid, Family: windowsAddr(addr).Family}
		err := windows.GetIpInterfaceEntry(&row)
		if errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return nil
		}
		if err != nil {
			return err
		}
		if time.Now().After(until) {
			return errors.New("Wintun adapter has not detached")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
