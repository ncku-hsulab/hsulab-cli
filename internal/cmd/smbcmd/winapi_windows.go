package smbcmd

import (
	"errors"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"github.com/danieljoos/wincred"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	mpr                  = windows.NewLazySystemDLL("mpr.dll")
	wnetAddConnection    = mpr.NewProc("WNetAddConnection2W")
	wnetCancelConnection = mpr.NewProc("WNetCancelConnection2W")
	wnetGetConnection    = mpr.NewProc("WNetGetConnectionW")
)

// windowsAPI calls Windows directly: no net.exe or cmdkey, which would take the password as an argument and answer in
// the display language.
type windowsAPI struct{}

func (windowsAPI) credential(host string) (string, bool) {
	c, err := wincred.GetDomainPassword(host)
	if err != nil || c == nil {
		return "", false
	}
	return c.UserName, true
}

func (windowsAPI) storeCredential(host, account, password string) error {
	c := wincred.NewDomainPassword(host)
	c.UserName, c.Comment = account, "HsuLab Connect"
	c.SetPassword(password)
	return c.Write()
}

func (windowsAPI) deleteCredential(host string) error {
	c, err := wincred.GetDomainPassword(host)
	if errors.Is(err, wincred.ErrElementNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return c.Delete()
}

func (windowsAPI) drives() (map[byte]drive, error) {
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return nil, err
	}
	out := map[byte]drive{}
	for i := range 26 {
		letter := byte('A' + i)
		if mask&(1<<i) != 0 {
			out[letter] = drive{}
		}
		name, err := windows.UTF16PtrFromString(string(letter) + ":")
		if err != nil {
			return nil, err
		}
		buffer := make([]uint16, 1024)
		size := uint32(1024)
		code, _, _ := wnetGetConnection.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&size))) //nolint:gosec // pointers for one Windows call
		if code == 0 {
			out[letter] = drive{remote: windows.UTF16ToString(buffer), connected: true}
		} else if remote := rememberedDrive(letter); remote != "" {
			out[letter] = drive{remote: remote}
		}
	}
	return out, nil
}

// rememberedDrive is the path of a drive Windows reconnects at sign-in.
func rememberedDrive(letter byte) string {
	key, err := registry.OpenKey(registry.CURRENT_USER, `Network\`+string(letter), registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer func() { _ = key.Close() }()
	remote, _, err := key.GetStringValue("RemotePath")
	if err != nil {
		return ""
	}
	return remote
}

// netResource is NETRESOURCEW.
type netResource struct {
	scope, kind, displayType, usage        uint32
	localName, remoteName, comment, vendor *uint16
}

func (windowsAPI) connectDrive(letter byte, remote string, persistent bool) error {
	local, err := windows.UTF16PtrFromString(string(letter) + ":")
	if err != nil {
		return err
	}
	path := append(utf16.Encode([]rune(remote)), 0)
	const typeDisk, updateProfile = 1, 1
	resource := netResource{kind: typeDisk, localName: local, remoteName: &path[0]}
	flags := uintptr(0)
	if persistent {
		flags = updateProfile
	}
	// No account and password: Windows takes them from Credential Manager.
	code, _, _ := wnetAddConnection.Call(uintptr(unsafe.Pointer(&resource)), 0, 0, flags) //nolint:gosec // pointers for one Windows call
	return winCode(code)
}

func (windowsAPI) disconnectDrive(letter byte) error {
	name, err := windows.UTF16PtrFromString(string(letter) + ":")
	if err != nil {
		return err
	}
	const updateProfile = 1
	code, _, _ := wnetCancelConnection.Call(uintptr(unsafe.Pointer(name)), updateProfile, 0) //nolint:gosec // pointers for one Windows call
	return winCode(code)
}

func winCode(code uintptr) error {
	if code == 0 {
		return nil
	}
	return winError(syscall.Errno(code)) //nolint:gosec // a system error code
}
