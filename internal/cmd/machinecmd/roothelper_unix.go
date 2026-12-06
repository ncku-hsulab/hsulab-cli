//go:build !windows

package machinecmd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/elevate"
)

// `machine add` or `machine reset-lock` started with sudo runs as root, but the sign-in, the credential store and
// the device key belong to the person who ran sudo. So the root process starts the command again as that person (dropping to their user ID
// itself, without another sudo) and stays behind as a root helper: the person's process sends it the fixed daemon
// steps (install, identity, genesis, uninstall, reset-lock-sign) over a pipe, and the helper runs them as root. No
// second password prompt, and nothing but those steps ever runs as root.

// rootHelperEnv names the helper's pipe file descriptors (requests, then answers) in the person's process.
const rootHelperEnv = "HSULAB_ROOT_HELPER"

// helperRequest is one step the person's process asks the root helper to run.
type helperRequest struct {
	Args  []string `json:"args"`
	Stdin []byte   `json:"stdin,omitempty"`
}

// helperReply is the step's outcome. Exit is -1 when the step could not be started; Error then says why.
type helperReply struct {
	Stdout []byte `json:"stdout"`
	Stderr []byte `json:"stderr"`
	Exit   int    `json:"exit"`
	Error  string `json:"error,omitempty"`
}

// allowedHelperArgs reports whether args is one of the daemon steps localDaemonArgs produces, so the helper never
// runs anything else as root.
func allowedHelperArgs(args []string) bool {
	switch {
	case slices.Equal(args, []string{"daemon", "install", "--yes"}):
		return true
	case len(args) == 5:
		head, origin := args[:len(args)-1], args[len(args)-1]
		return slices.Equal(head, []string{"daemon", "install", "--yes", "--portal"}) && strings.HasPrefix(origin, "https://")
	}
	for _, allowed := range [][]string{
		{"daemon", "identity"},
		{"daemon", "genesis", "--file", "-"},
		{"daemon", "uninstall", "--yes", "--purge"},
		resetLockSignArgs,
	} {
		if slices.Equal(args, allowed) {
			return true
		}
	}
	return false
}

// maxGroups is the most supplementary groups setgroups accepts everywhere (NGROUPS on macOS is 16).
const maxGroups = 16

// ownerAccount is the person sudo ran for, as the process to start needs it.
type ownerAccount struct {
	name     string
	uid, gid uint32
	groups   []uint32
	home     string
}

func lookupOwner(name string) (ownerAccount, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return ownerAccount{}, err
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil {
		return ownerAccount{}, fmt.Errorf("user %s has a non-numeric ID", name)
	}
	acct := ownerAccount{name: name, uid: uint32(uid), gid: uint32(gid), home: u.HomeDir}
	if ids, err := u.GroupIds(); err == nil {
		for _, id := range ids {
			if n, err := strconv.ParseUint(id, 10, 32); err == nil && len(acct.groups) < maxGroups {
				acct.groups = append(acct.groups, uint32(n))
			}
		}
	}
	return acct, nil
}

// ownerEnv is the person's environment for the re-run: this process's (sudo has already reset it) without what
// names root or the sudo session, with the person's HOME, USER and LOGNAME, the HSULAB_* settings, and the helper.
func ownerEnv(base []string, acct ownerAccount, helper string) []string {
	drop := map[string]bool{"HOME": true, "USER": true, "LOGNAME": true, "MAIL": true, rootHelperEnv: true}
	var out []string
	for _, kv := range base {
		name, _, _ := strings.Cut(kv, "=")
		if drop[name] || strings.HasPrefix(name, "SUDO_") {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, "HOME="+acct.home, "USER="+acct.name, "LOGNAME="+acct.name)
	out = append(out, elevate.Env()...)
	return append(out, rootHelperEnv+"="+helper)
}

// reexecAsOwner runs the command as the person who ran sudo and serves its daemon steps as root. It reports whether
// it did the work. A failure of the re-run is the person's process's own, already reported on the terminal: it is
// returned silently with that exit status.
func reexecAsOwner(ctx context.Context) (bool, error) {
	name := os.Getenv("SUDO_USER")
	if os.Geteuid() != 0 || name == "" || name == "root" || os.Getenv(rootHelperEnv) != "" {
		return false, nil
	}
	acct, err := lookupOwner(name)
	if err != nil {
		return true, err
	}
	exe, err := elevate.Executable()
	if err != nil {
		return true, err
	}
	// requests: the person's process writes, the helper reads; answers the other way.
	reqR, reqW, err := os.Pipe()
	if err != nil {
		return true, err
	}
	ansR, ansW, err := os.Pipe()
	if err != nil {
		return true, err
	}
	cmd := exec.CommandContext(ctx, exe, os.Args[1:]...) //nolint:gosec // re-runs this executable as the original user
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.ExtraFiles = []*os.File{reqW, ansR} // fds 3 and 4 in the child
	cmd.Env = ownerEnv(os.Environ(), acct, "3,4")
	cmd.Dir = acct.home
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: acct.uid, Gid: acct.gid, Groups: acct.groups}}
	cmdutil.FlushTerminalInput(os.Stdin)
	if err := cmd.Start(); err != nil {
		return true, err
	}
	// Only the child keeps its ends.
	_ = reqW.Close()
	_ = ansR.Close()
	served := make(chan struct{})
	go func() {
		defer close(served)
		serveRootHelper(ctx, exe, reqR, ansW)
	}()
	waitErr := cmd.Wait()
	_ = reqR.Close()
	_ = ansW.Close()
	<-served
	var exit *exec.ExitError
	if errors.As(waitErr, &exit) {
		return true, clierr.Silent(clierr.ExitCode(exit.ExitCode()))
	}
	return true, waitErr
}

// serveRootHelper answers the person's process: one JSON request per line, one JSON reply per line, until it closes.
func serveRootHelper(ctx context.Context, exe string, requests *os.File, answers *os.File) {
	in := bufio.NewScanner(requests)
	in.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	enc := json.NewEncoder(answers)
	for in.Scan() {
		var req helperRequest
		reply := helperReply{Exit: -1}
		switch err := json.Unmarshal(in.Bytes(), &req); {
		case err != nil:
			reply.Error = "bad request"
		case !allowedHelperArgs(req.Args):
			reply.Error = "not an allowed step: " + strings.Join(req.Args, " ")
		default:
			reply = runAsRoot(ctx, exe, req)
		}
		if enc.Encode(reply) != nil {
			return
		}
	}
}

func runAsRoot(ctx context.Context, exe string, req helperRequest) helperReply {
	cmd := rootCommand(ctx, exe, req.Args...)
	if req.Stdin != nil {
		cmd.Stdin = bytes.NewReader(req.Stdin)
	}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	reply := helperReply{Stdout: out.Bytes(), Stderr: errOut.Bytes()}
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		reply.Exit = exit.ExitCode()
	case err != nil:
		reply.Exit, reply.Error = -1, err.Error()
	}
	return reply
}

// rootHelper is the person's end of the root helper.
type rootHelper struct {
	enc *json.Encoder
	dec *json.Decoder
}

// rootHelperFromEnv returns the helper this process was started with, if any. It is made once: a second
// os.NewFile on the same descriptors would close them when garbage-collected.
var rootHelperFromEnv = sync.OnceValue(newRootHelperFromEnv)

func newRootHelperFromEnv() *rootHelper {
	fds := strings.Split(os.Getenv(rootHelperEnv), ",")
	if len(fds) != 2 {
		return nil
	}
	w, err1 := strconv.Atoi(fds[0])
	r, err2 := strconv.Atoi(fds[1])
	if err1 != nil || err2 != nil {
		return nil
	}
	// Programs this process starts (a browser, ssh) must not inherit a line to the root helper.
	syscall.CloseOnExec(w)
	syscall.CloseOnExec(r)
	return &rootHelper{
		enc: json.NewEncoder(os.NewFile(uintptr(w), "root-helper-requests")),
		dec: json.NewDecoder(os.NewFile(uintptr(r), "root-helper-answers")),
	}
}

// run asks the helper to run one daemon step as root.
func (h *rootHelper) run(args []string, stdin []byte) (helperReply, error) {
	if err := h.enc.Encode(helperRequest{Args: args, Stdin: stdin}); err != nil {
		return helperReply{}, err
	}
	var reply helperReply
	if err := h.dec.Decode(&reply); err != nil {
		return helperReply{}, err
	}
	if reply.Exit == -1 {
		return reply, errors.New(reply.Error)
	}
	return reply, nil
}
