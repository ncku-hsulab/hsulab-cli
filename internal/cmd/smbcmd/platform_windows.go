package smbcmd

import (
	"os"

	"golang.org/x/sys/windows"

	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

func systemMounter(*iostreams.IOStreams) (mounter, error) { return &winMounter{api: windowsAPI{}}, nil }

// hideInput turns off the echo of the console and returns how to turn it on again.
func hideInput(f *os.File) (func(), error) {
	handle := windows.Handle(f.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(handle, &mode); err != nil {
		return nil, err
	}
	if err := windows.SetConsoleMode(handle, mode&^windows.ENABLE_ECHO_INPUT); err != nil {
		return nil, err
	}
	return func() { _ = windows.SetConsoleMode(handle, mode) }, nil
}

func ownedByThisUser(os.FileInfo) bool { return false }
