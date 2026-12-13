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

func changeWindowsRow[T windows.MibIpInterfaceRow | windows.MibUnicastIpAddressRow | windows.MibIpForwardRow2](name string, row *T) error {
	proc := ipHelper.NewProc(name)
	if err := proc.Find(); err != nil {
		return err
	}
	// NETIO_STATUS is the return value, not the last-error register.
	if rc, _, _ := proc.Call(uintptr(unsafe.Pointer(row))); rc != 0 { // #nosec G103 -- IP Helper takes a pointer to the corresponding x/sys MIB row.
		return fmt.Errorf("%s: %w", name, windows.Errno(rc))
	}
	return nil
}

// x/sys documents these two views of its aligned SOCKADDR_INET union.
// Select the matching family before interpreting the address bytes.
func windowsInet4(raw *windows.RawSockaddrInet) *windows.RawSockaddrInet4 {
	return (*windows.RawSockaddrInet4)(unsafe.Pointer(raw)) // #nosec G103 -- IPv4 member of SOCKADDR_INET.
}

func windowsInet6(raw *windows.RawSockaddrInet) *windows.RawSockaddrInet6 {
	return (*windows.RawSockaddrInet6)(unsafe.Pointer(raw)) // #nosec G103 -- IPv6-sized storage for SOCKADDR_INET.
}

func windowsHostBits(ip netip.Addr) uint8 {
	if ip.Is4() {
		return 32
	}
	return 128
}

func windowsAddr(ip netip.Addr) windows.RawSockaddrInet {
	var raw windows.RawSockaddrInet
	if ip.Is4() {
		*windowsInet4(&raw) = windows.RawSockaddrInet4{Family: windows.AF_INET, Addr: ip.As4()}
	} else {
		*windowsInet6(&raw) = windows.RawSockaddrInet6{Family: windows.AF_INET6, Addr: ip.As16()}
	}
	return raw
}

func windowsPrefix(dst windows.IpAddressPrefix) netip.Prefix {
	switch dst.Prefix.Family {
	case windows.AF_INET:
		raw := windowsInet4(&dst.Prefix)
		return netip.PrefixFrom(netip.AddrFrom4(raw.Addr), int(dst.PrefixLength))
	case windows.AF_INET6:
		raw := windowsInet6(&dst.Prefix)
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
	defer windows.FreeMibTable(unsafe.Pointer(table)) // #nosec G103 -- Release the original GetIpForwardTable2 allocation.
	for _, route := range table.Rows() {
		if prefix := windowsPrefix(route.DestinationPrefix); prefix.Bits() > 0 && prefix.Contains(ip) {
			return fmt.Errorf("existing route %s covers %s, refusing to replace it", prefix, ip)
		}
	}
	return nil
}

// Read back the current row for every change. Reusing the setup row here
// would overwrite settings that changed since the adapter was created.
func setWindowsMTU(luid uint64, ip netip.Addr, mtu uint32) error {
	iface := windows.MibIpInterfaceRow{InterfaceLuid: luid, Family: windowsAddr(ip).Family}
	if err := windows.GetIpInterfaceEntry(&iface); err != nil {
		return err
	}
	if iface.NlMtu == mtu {
		return nil
	}
	iface.NlMtu = mtu
	return changeWindowsRow("SetIpInterfaceEntry", &iface)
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
	if err := changeWindowsRow("SetIpInterfaceEntry", &iface); err != nil {
		return err
	}
	row := windows.MibUnicastIpAddressRow{
		Address:       *windowsInet6(&raw),
		InterfaceLuid: luid, PrefixOrigin: windows.IpPrefixOriginManual, SuffixOrigin: windows.IpSuffixOriginManual,
		ValidLifetime: ^uint32(0), PreferredLifetime: ^uint32(0), OnLinkPrefixLength: windowsHostBits(ip),
	}
	if err := changeWindowsRow("CreateUnicastIpAddressEntry", &row); err != nil {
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
			return errors.New("mesh address rejected by Windows")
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
		DestinationPrefix: windows.IpAddressPrefix{Prefix: raw, PrefixLength: windowsHostBits(dst)},
		NextHop:           windows.RawSockaddrInet{Family: raw.Family},
		ValidLifetime:     ^uint32(0), PreferredLifetime: ^uint32(0), Protocol: windows.MIB_IPPROTO_NETMGMT,
	}
}

func windowsHostRoute(luid uint64, dst netip.Addr, remove bool) error {
	row := windowsRouteRow(luid, dst)
	if remove {
		err := changeWindowsRow("DeleteIpForwardEntry2", &row)
		if errors.Is(err, windows.ERROR_NOT_FOUND) {
			return nil
		}
		return err
	}
	return changeWindowsRow("CreateIpForwardEntry2", &row)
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
			return errors.New("timed out waiting for Wintun adapter to detach")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
