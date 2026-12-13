package sshcmd

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Releases up to v0.1.29 wrote the managed block with "hsulab ssh proxy" and "hsulab ssh cert"; those commands are
// now "hsulab connect ssh …". The old forms end the lines exactly like this. Certificates are now per host and login
// (%r), so the cert check names the login and the certificate file carries it.
const (
	oldProxyTail    = " ssh proxy %h %p %r"
	newProxyTail    = " connect ssh proxy %h %p %r"
	oldCertTail     = ` ssh cert --ensure %h"`
	newCertTail     = ` connect ssh cert --ensure %h %r"`
	oldCertFileTail = "/%h-cert.pub"
	newCertFileTail = "/%h-%r-cert.pub"
)

// MigrateBlock rewrites a managed block written for the old command names to the connect ssh forms. The executable
// path, the key directory and every other line stay as they were, so a block that points at one hsulab is never
// switched to another. It reports whether anything changed; a config without a block, or with a current one, is
// returned as is.
func MigrateBlock(config []byte) ([]byte, bool) {
	start, end, ok := blockSpan(config)
	if !ok {
		return config, false
	}
	lines := strings.Split(string(config[start:end]), "\n")
	changed := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "Host *.ssh.hsulab.internal" || strings.HasPrefix(trimmed, "Match host *.ssh.hsulab.internal exec ") {
			line = strings.Replace(line, "*.ssh.hsulab.internal", "*"+HostSuffix, 1)
			changed = changed || lines[i] != line
			lines[i] = line
		}
		switch {
		case strings.HasPrefix(trimmed, "ProxyCommand ") && strings.HasSuffix(line, oldProxyTail) && !strings.HasSuffix(line, newProxyTail):
			lines[i] = strings.TrimSuffix(line, oldProxyTail) + newProxyTail
			changed = true
		case strings.HasPrefix(trimmed, "Match ") && strings.HasSuffix(line, oldCertTail):
			// Also the connect form without the login: TrimSuffix keeps " connect" before it.
			lines[i] = strings.TrimSuffix(strings.TrimSuffix(line, oldCertTail), " connect") + newCertTail
			changed = true
		case strings.HasPrefix(trimmed, "CertificateFile ") && strings.HasSuffix(line, oldCertFileTail):
			lines[i] = strings.TrimSuffix(line, oldCertFileTail) + newCertFileTail
			changed = true
		}
	}
	if !changed {
		return config, false
	}
	out := make([]byte, 0, len(config)+32)
	out = append(out, config[:start]...)
	out = append(out, strings.Join(lines, "\n")...)
	return append(out, config[end:]...), true
}

// MigrateConfig brings the managed block in home's ~/.ssh/config to the current command names
// when SSH uses it. It does nothing as root:
// a root run (hsulabd, sudo) must not write a person's ssh config, which ssh refuses once root owns it. A symlinked
// config is written through to its target.
func MigrateConfig(home string) (bool, error) {
	if home == "" || (runtime.GOOS != "windows" && os.Geteuid() == 0) {
		return false, nil
	}
	path := filepath.Join(home, ".ssh", "config")
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	} else if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	old, mode, err := readConfig(path)
	if err != nil || !bytes.Contains(old, []byte(beginMarker)) {
		return false, err
	}
	next, changed := MigrateBlock(old)
	if !changed {
		return false, nil
	}
	return true, WriteFileAtomic(path, next, mode)
}

// OldCommand answers an invocation of the removed hsulab ssh proxy|cert, which only an ssh config written by an
// earlier release still makes. The proxy migrates the config when possible, so the next ssh works. It
// reports false for anything else. The cert check (ssh's Match exec) fails quietly, because ssh then runs the proxy
// line, which prints the one message.
func OldCommand(args []string, home string, stderr io.Writer) bool {
	if len(args) < 2 || args[0] != "ssh" || (args[1] != "proxy" && args[1] != "cert") {
		return false
	}
	if args[1] == "proxy" && (len(args) == 4 || len(args) == 5) {
		_, _ = MigrateConfig(home)
		key := "old_command_setup"
		if data, err := os.ReadFile(filepath.Join(home, ".ssh", "config")); err == nil && bytes.Contains(data, []byte(newProxyTail)) {
			key = "old_command_migrated"
		}
		_, _ = fmt.Fprintln(stderr, msg.T(key))
	}
	return true
}
