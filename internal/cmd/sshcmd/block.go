package sshcmd

import (
	"bytes"
	"strings"
)

// The managed block in ~/.ssh/config. Setup writes it at the top of the file, so it takes
// precedence, and removal cuts exactly the bytes setup added: the file is then byte-identical to
// what it was before setup.
const (
	beginMarker = "# BEGIN hsulab (managed)"
	endMarker   = "# END hsulab"
)

// Block is the managed block. Its last line is followed by one blank line, which is part of the
// block, so that removal leaves the original file untouched.
func Block() string {
	return strings.Join([]string{
		beginMarker,
		"Host *.ssh.hsulab.internal",
		"  ProxyCommand hsulab ssh proxy %h %p %r",
		"  UserKnownHostsFile ~/.config/hsulab/ssh/known_hosts",
		"  StrictHostKeyChecking yes",
		`Match host *.ssh.hsulab.internal exec "hsulab ssh cert --ensure %h"`,
		"  CertificateFile ~/.config/hsulab/ssh/id_ed25519-cert.pub",
		"  IdentityFile ~/.config/hsulab/ssh/id_ed25519",
		endMarker,
	}, "\n") + "\n\n"
}

// HasBlock reports whether the managed block is present.
func HasBlock(config []byte) bool {
	_, _, ok := blockSpan(config)
	return ok
}

// InstallBlock returns config with the managed block set. An existing block is replaced in place,
// and a new one is put at the top of the file. Running it again changes nothing.
func InstallBlock(config []byte) []byte {
	if start, end, ok := blockSpan(config); ok {
		out := make([]byte, 0, len(config))
		out = append(out, config[:start]...)
		out = append(out, Block()...)
		return append(out, config[end:]...)
	}
	out := make([]byte, 0, len(config)+len(Block()))
	out = append(out, Block()...)
	return append(out, config...)
}

// RemoveBlock returns config without the managed block. It reports false when there was no block.
func RemoveBlock(config []byte) ([]byte, bool) {
	start, end, ok := blockSpan(config)
	if !ok {
		return config, false
	}
	out := make([]byte, 0, len(config))
	out = append(out, config[:start]...)
	return append(out, config[end:]...), true
}

// blockSpan finds the managed block: start is the first byte of the BEGIN line, end is the byte
// after the blank line that follows the END line.
func blockSpan(config []byte) (start, end int, ok bool) {
	begin := []byte(beginMarker + "\n")
	end0 := []byte("\n" + endMarker + "\n")
	at := 0
	for {
		i := bytes.Index(config[at:], begin)
		if i < 0 {
			return 0, 0, false
		}
		i += at
		if i == 0 || config[i-1] == '\n' {
			start = i
			break
		}
		at = i + len(begin)
	}
	j := bytes.Index(config[start:], end0)
	if j < 0 {
		return 0, 0, false
	}
	end = start + j + len(end0)
	// The blank line that setup adds after END.
	if end < len(config) && config[end] == '\n' {
		end++
	}
	return start, end, true
}
