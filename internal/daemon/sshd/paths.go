package sshd

import "path/filepath"

// Production locations. sshd reads the drop-in and CA from these absolute paths, so the drop-in
// content never depends on the test root.
const (
	DropInFile  = "/etc/ssh/sshd_config.d/50-hsulab.conf"
	CAFile      = "/etc/hsulab/ssh_ca.pub"
	IndexFile   = "/etc/hsulab/ssh_principals.json"
	TunnelsFile = "/etc/hsulab/ssh_tunnels.json"
	HelperFile  = "/usr/local/libexec/hsulabd-principals"
	BinaryFile  = "/usr/local/libexec/hsulabd/hsulab"
	sshdConfig  = "/etc/ssh/sshd_config"
	hostKeyGlob = "/etc/ssh/ssh_host_*_key.pub"
)

// Paths maps the production locations under Root. Root is empty on a real machine and a
// temporary directory in tests.
type Paths struct {
	Root string
}

func (p Paths) at(path string) string { return filepath.Join(p.Root, path) }

// DropIn is the sshd drop-in file.
func (p Paths) DropIn() string { return p.at(DropInFile) }

// CA is the Portal-certificate CA public key file.
func (p Paths) CA() string { return p.at(CAFile) }

// Index is the principals index the helper reads.
func (p Paths) Index() string { return p.at(IndexFile) }

// Tunnels is the table of open SSH tunnels the principals helper matches each login against.
func (p Paths) Tunnels() string { return p.at(TunnelsFile) }

// Helper is the root-owned AuthorizedPrincipalsCommand script.
func (p Paths) Helper() string { return p.at(HelperFile) }

// SSHDConfig is the main sshd configuration, read to check that drop-ins are included.
func (p Paths) SSHDConfig() string { return p.at(sshdConfig) }

// HostKeyGlob matches the host public keys.
func (p Paths) HostKeyGlob() string { return p.at(hostKeyGlob) }
