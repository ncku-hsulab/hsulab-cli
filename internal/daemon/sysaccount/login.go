package sysaccount

import (
	"context"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// LoginAccountsMax bounds the login account list one sshd status reports (PROTOCOL.md 12.5).
const LoginAccountsMax = 200

// maxUID is the first UID that is never an ordinary login account (nobody is 65534 on Linux).
const maxUID = 60000

// defaultUIDMin is the Linux default of UID_MIN when /etc/login.defs does not set it.
const defaultUIDMin = 1000

// darwinUIDMin is where macOS ordinary accounts start; macOS has no login.defs.
const darwinUIDMin = 500

// dsclTimeout bounds the one dscl run that lists macOS accounts.
const dsclTimeout = 5 * time.Second

// LoginAccounts lists the ordinary login accounts of the machine rooted at root ("/" on a machine). Only
// usernames leave this package: no UIDs, homes or GECOS. An account is listed when its UID is at least
// UID_MIN and below 60000, its shell is not nologin or false, and the same-name rule accepts the name (a
// portable POSIX name, not "_"-prefixed, not reserved). The result is sorted and at most LoginAccountsMax.
// The error is non-nil when the machine's account database cannot be read; the caller then reports none.
func LoginAccounts(root string) ([]string, error) {
	return loginAccounts(runtime.GOOS, root, dscl)
}

// dscl returns the name and UID, and the name and shell, of every local macOS account.
func dscl() (uids []byte, shells []byte, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), dsclTimeout)
	defer cancel()
	uids, err = exec.CommandContext(ctx, "/usr/bin/dscl", ".", "-list", "/Users", "UniqueID").Output()
	if err != nil {
		return nil, nil, err
	}
	shells, err = exec.CommandContext(ctx, "/usr/bin/dscl", ".", "-list", "/Users", "UserShell").Output()
	return uids, shells, err
}

func loginAccounts(goos, root string, darwinSource func() ([]byte, []byte, error)) ([]string, error) {
	if goos == "darwin" {
		uids, shells, err := darwinSource()
		if err != nil {
			return nil, err
		}
		return selectLogin(darwinEntries(uids, shells), darwinUIDMin), nil
	}
	passwd, err := os.ReadFile(filepath.Join(root, "etc", "passwd"))
	if err != nil {
		return nil, err
	}
	defs, _ := os.ReadFile(filepath.Join(root, "etc", "login.defs"))
	return selectLogin(parsePasswd(passwd), uidMinOf(defs)), nil
}

// passwdEntry is one account as the login-account rule sees it.
type passwdEntry struct {
	Name  string
	UID   int
	Shell string
}

// parsePasswd reads name:passwd:uid:gid:gecos:home:shell lines. Malformed lines are skipped.
func parsePasswd(data []byte) []passwdEntry {
	var out []passwdEntry
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		if err != nil {
			continue
		}
		out = append(out, passwdEntry{Name: f[0], UID: uid, Shell: f[6]})
	}
	return out
}

// uidMinOf reads UID_MIN from login.defs text; an absent or invalid value is the Linux default.
func uidMinOf(defs []byte) int {
	for line := range strings.SplitSeq(string(defs), "\n") {
		f := strings.Fields(strings.SplitN(line, "#", 2)[0])
		if len(f) != 2 || f[0] != "UID_MIN" {
			continue
		}
		if n, err := strconv.Atoi(f[1]); err == nil && n >= 0 {
			return n
		}
	}
	return defaultUIDMin
}

// darwinEntries joins `dscl . -list /Users UniqueID` and `UserShell` output. A name with a space, or an account
// without a shell (no login), is skipped: the macOS listing cannot show it reliably, so it is not offered.
func darwinEntries(uids, shells []byte) []passwdEntry {
	shellOf := map[string]string{}
	for line := range strings.SplitSeq(string(shells), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 {
			shellOf[f[0]] = f[1]
		}
	}
	var out []passwdEntry
	for line := range strings.SplitSeq(string(uids), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		uid, err := strconv.Atoi(f[1])
		shell, ok := shellOf[f[0]]
		if err != nil || !ok {
			continue
		}
		out = append(out, passwdEntry{Name: f[0], UID: uid, Shell: shell})
	}
	return out
}

// selectLogin applies the login-account rule and returns the sorted, capped usernames.
func selectLogin(entries []passwdEntry, uidMin int) []string {
	var out []string
	for _, e := range entries {
		if e.UID < uidMin || e.UID >= maxUID {
			continue
		}
		if shell := path.Base(e.Shell); shell == "nologin" || shell == "false" {
			continue
		}
		if _, ok := policy.DefaultSSHAccount(e.Name); !ok {
			continue
		}
		if !slices.Contains(out, e.Name) {
			out = append(out, e.Name)
		}
	}
	slices.Sort(out)
	if len(out) > LoginAccountsMax {
		out = out[:LoginAccountsMax]
	}
	return out
}
