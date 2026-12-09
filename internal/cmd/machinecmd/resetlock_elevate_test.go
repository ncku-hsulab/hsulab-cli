//go:build !windows

package machinecmd

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"slices"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// stubRoot records direct (already-root) runs and runs a stand-in instead.
func stubRoot(t *testing.T, standIn string) *[][]string {
	t.Helper()
	var calls [][]string
	prev := rootCommand
	rootCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		calls = append(calls, append([]string{name}, args...))
		return exec.CommandContext(ctx, standIn)
	}
	t.Cleanup(func() { rootCommand = prev })
	return &calls
}

func catCmd(ctx context.Context) *exec.Cmd { return exec.CommandContext(ctx, "cat") }

// As a normal user the root step goes through sudo with the binary's absolute path (sudo's secure_path rarely has
// ~/.local/bin) and the HSULAB_* settings; the request goes in on stdin and the envelope comes back on stdout.
func TestResetLockSignAsksSudoWithAbsolutePathAndEnv(t *testing.T) {
	t.Setenv("HSULAB_PORTAL", "https://portal.example.test")
	stubEuid(t, 1000)
	sudo := stubSudo(t, catCmd)
	direct := stubRoot(t, "cat")
	request := []byte(`{"signers":[]}`)
	out, err := runResetLockSign(context.Background(), "/home/a/.local/bin/hsulab", nil, request)
	if err != nil || string(out) != string(request) {
		t.Fatalf("out %q, err %v", out, err)
	}
	if len(*direct) != 0 || len(*sudo) != 1 {
		t.Fatalf("sudo %v, direct %v", *sudo, *direct)
	}
	call := (*sudo)[0]
	if call[0] != "--" || call[1] != "env" || !slices.Contains(call, "HSULAB_PORTAL=https://portal.example.test") {
		t.Fatalf("sudo args %v", call)
	}
	if tail := call[len(call)-3:]; !slices.Equal(tail, []string{"/home/a/.local/bin/hsulab", "daemon", "reset-lock-sign"}) {
		t.Fatalf("sudo runs %v", tail)
	}
}

// Already root (a root shell, or sudo with no person to drop to): no second sudo.
func TestResetLockSignRunsDirectlyAsRoot(t *testing.T) {
	stubEuid(t, 0)
	sudo := stubSudo(t, catCmd)
	direct := stubRoot(t, "cat")
	request := []byte(`{"signers":[]}`)
	out, err := runResetLockSign(context.Background(), "/usr/local/bin/hsulab", nil, request)
	if err != nil || string(out) != string(request) {
		t.Fatalf("out %q, err %v", out, err)
	}
	if len(*sudo) != 0 || len(*direct) != 1 || !slices.Equal((*direct)[0], []string{"/usr/local/bin/hsulab", "daemon", "reset-lock-sign"}) {
		t.Fatalf("sudo %v, direct %v", *sudo, *direct)
	}
}

func TestResetLockSignFailureIsReported(t *testing.T) {
	stubEuid(t, 1000)
	stubSudo(t, func(ctx context.Context) *exec.Cmd { return exec.CommandContext(ctx, "false") })
	_, err := runResetLockSign(context.Background(), "/bin/hsulab", nil, []byte(`{}`))
	if e := clierr.AsError(err); e.Code != "reset_lock_sign_failed" {
		t.Fatalf("got %v", err)
	}
}

// Started with `sudo hsulab connect machine reset-lock`: the command runs as the person and the root helper signs, with
// no second sudo and no direct root run in the person's process.
func TestResetLockSignUsesTheRootHelper(t *testing.T) {
	stubEuid(t, 1000)
	sudo := stubSudo(t, catCmd)
	direct := stubRoot(t, "cat")
	reqR, reqW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	ansR, ansW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reqR.Close(); _ = reqW.Close(); _ = ansR.Close(); _ = ansW.Close() })
	got := make(chan helperRequest, 1)
	go func() {
		in := bufio.NewScanner(reqR)
		if !in.Scan() {
			return
		}
		var req helperRequest
		_ = json.Unmarshal(in.Bytes(), &req)
		got <- req
		_ = json.NewEncoder(ansW).Encode(helperReply{Stdout: []byte(`{"payload":"e30"}`)})
	}()
	helper := &rootHelper{enc: json.NewEncoder(reqW), dec: json.NewDecoder(ansR)}
	out, err := runResetLockSign(context.Background(), "/bin/hsulab", helper, []byte(`{"signers":[]}`))
	if err != nil || string(out) != `{"payload":"e30"}` {
		t.Fatalf("out %q, err %v", out, err)
	}
	req := <-got
	if !slices.Equal(req.Args, []string{"daemon", "reset-lock-sign"}) || string(req.Stdin) != `{"signers":[]}` {
		t.Fatalf("helper request %+v", req)
	}
	if len(*sudo) != 0 || len(*direct) != 0 {
		t.Fatalf("sudo %v, direct %v", *sudo, *direct)
	}
}

func TestRootHelperAllowsTheResetLockStep(t *testing.T) {
	if !allowedHelperArgs([]string{"daemon", "reset-lock-sign"}) {
		t.Fatal("reset-lock-sign must be allowed")
	}
	for _, args := range [][]string{{"daemon", "reset-lock-sign", "--x"}, {"connect", "machine", "reset-lock"}, {"sh", "-c", "id"}} {
		if allowedHelperArgs(args) {
			t.Fatalf("%v must be refused", args)
		}
	}
}
