package smbcmd

import (
	"os"

	"golang.org/x/sys/unix"

	"github.com/ncku-hsulab/hsulab-cli/internal/config"
	"github.com/ncku-hsulab/hsulab-cli/internal/elevate"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

const (
	getTermios = unix.TIOCGETA
	setTermios = unix.TIOCSETA
)

func systemMounter(*iostreams.IOStreams) (mounter, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	exe, err := elevate.Executable()
	if err != nil {
		return nil, err
	}
	dir, err := config.Dir()
	if err != nil {
		return nil, err
	}
	return &macMounter{run: runCommand, mountURL: mountNetFS, item: launchAgent(home, exe, dir)}, nil
}
