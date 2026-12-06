package sshcmd

import (
	"bytes"
	"path/filepath"
	"strings"
)

// The managed block in ~/.ssh/config. Setup writes it at the top of the file, so its options win
// (ssh keeps the first value it reads), and removal cuts exactly the bytes setup added: the file is
// then byte-identical to what it was before setup.
const (
	beginMarker = "# BEGIN hsulab (managed)"
	endMarker   = "# END hsulab"
)

// DefaultCommand is the command the block runs when the executable's path cannot be written into
// ssh_config as is. It then has to be on the PATH that ssh (and VS Code) see.
const DefaultCommand = "hsulab"

// Block is the managed block for the hsulab executable at command. Its last line is followed by one
// blank line, which is part of the block, so that removal leaves the original file untouched.
//
// ssh_config has no end for a Host or Match section: every line up to the next Host or Match belongs
// to it. The block therefore ends with "Match all", which returns to the unconditional context, so
// the user's lines after the block (Include lines, options without a Host) are read exactly as they
// were before setup. Version 0.1.19 ended the block inside its Match section; setup replaces such a
// block in place.
//
// The Match exec line succeeds only when the key and a valid certificate exist (it creates and renews
// them), so ssh never warns about a missing identity and falls back to the person's own keys when
// Portal certificates are not offered.
func Block(command string) string {
	return strings.Join([]string{
		beginMarker,
		"Host *.ssh.hsulab.internal",
		"  ProxyCommand " + command + " ssh proxy %h %p %r",
		"  UserKnownHostsFile ~/.config/hsulab/ssh/known_hosts",
		"  StrictHostKeyChecking yes",
		`Match host *.ssh.hsulab.internal exec "` + command + ` ssh cert --ensure %h"`,
		"  CertificateFile ~/.config/hsulab/ssh/id_ed25519-cert.pub",
		"  IdentityFile ~/.config/hsulab/ssh/id_ed25519",
		"Match all",
		endMarker,
	}, "\n") + "\n\n"
}

// BlockCommand returns how the block names the hsulab executable at path: the absolute path when
// ssh_config can hold it without quoting, so ssh and VS Code find it whatever their PATH is, and
// DefaultCommand otherwise. ssh_config splits on spaces and expands % tokens, and Windows paths are
// written with forward slashes.
func BlockCommand(path string) string {
	if path == "" || !filepath.IsAbs(path) {
		return DefaultCommand
	}
	p := filepath.ToSlash(path)
	if strings.ContainsAny(p, " \t\"'%#\\") {
		return DefaultCommand
	}
	return p
}

// HasBlock reports whether the managed block is present.
func HasBlock(config []byte) bool {
	_, _, ok := blockSpan(config)
	return ok
}

// InstallBlock returns config with the managed block set. An existing block is replaced in place,
// and a new one is put at the top of the file. Running it again changes nothing.
func InstallBlock(config []byte, command string) []byte {
	block := Block(command)
	if start, end, ok := blockSpan(config); ok {
		out := make([]byte, 0, len(config))
		out = append(out, config[:start]...)
		out = append(out, block...)
		return append(out, config[end:]...)
	}
	out := make([]byte, 0, len(config)+len(block))
	out = append(out, block...)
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
