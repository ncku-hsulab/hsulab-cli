package sshd

import (
	"bytes"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// sshdWords is %C as OpenSSH really passes it to AuthorizedPrincipalsCommand: one argument, sshd's own endpoint first
// and the client second (OpenSSH 9.6p1 and 10.5p1), the reverse of the order sshd_config(5) documents. hsulabd v0.1.29
// read it in the documented order, found no tunnel and refused every certificate login (no_tunnel).
var sshdWords = []string{"127.0.0.1 22 127.0.0.1 50321"}

type logged struct {
	refused bool
	line    string
}

func captureLog(t *testing.T) *[]logged {
	t.Helper()
	var got []logged
	old := principalsLog
	principalsLog = func(refused bool, line string) { got = append(got, logged{refused, line}) }
	t.Cleanup(func() { principalsLog = old })
	return &got
}

func TestRunPrincipalsAcceptsSSHDEndpointOrder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the principals helper does not run on Windows")
	}
	logs := captureLog(t)
	dir := t.TempDir()
	index := filepath.Join(dir, "ssh_principals.json")
	tunnels := filepath.Join(dir, "ssh_tunnels.json")
	if _, err := WriteIndex(index, testIndex(true)); err != nil {
		t.Fatal(err)
	}
	writeTestTunnels(t, tunnels, TunnelEntry{Client: clientEP, Server: serverEP, UserID: tunnelUser, GrantID: "g-active", Account: "alice", RootKeyID: testRoot, DeviceKeyID: tunnelDev})
	key := tunnelUser + ":g-active:" + tunnelDev
	for _, words := range [][]string{sshdWords, clientWords} {
		var out, errOut bytes.Buffer
		RunPrincipals(index, tunnels, "alice", key, words, time.Now(), &out, &errOut)
		if out.String() != "alice\n" || strings.TrimSpace(errOut.String()) != "hsulabd-principals: active" {
			t.Fatalf("%%C %q: out=%q err=%q", words, out.String(), errOut.String())
		}
	}
	if len(*logs) != 2 || (*logs)[0].refused || !strings.Contains((*logs)[0].line, "allowed: reason=active") {
		t.Fatalf("allowed logins not logged: %+v", *logs)
	}
	// Another client port on the same sshd is another connection.
	var out, errOut bytes.Buffer
	RunPrincipals(index, tunnels, "alice", key, []string{"127.0.0.1 22 127.0.0.1 50999"}, time.Now(), &out, &errOut)
	if out.Len() != 0 || strings.TrimSpace(errOut.String()) != "hsulabd-principals: "+ReasonNoTunnel {
		t.Fatalf("other connection: out=%q err=%q", out.String(), errOut.String())
	}
}

// sshd drops the helper's stderr, so every refusal reaches the system log with its reason, the login name, the key ID
// and the endpoint, quoted so that a crafted key ID cannot add a line.
func TestRunPrincipalsLogsRefusals(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the principals helper does not run on Windows")
	}
	logs := captureLog(t)
	dir := t.TempDir()
	index := filepath.Join(dir, "ssh_principals.json")
	var out, errOut bytes.Buffer
	RunPrincipals(index, filepath.Join(dir, "none.json"), "alice", "k", sshdWords, time.Now(), &out, &errOut)
	if _, err := WriteIndex(index, testIndex(true)); err != nil {
		t.Fatal(err)
	}
	RunPrincipals(index, filepath.Join(dir, "none.json"), "alice", tunnelUser+":g-active:"+tunnelDev+"\nforged", sshdWords, time.Now(), &out, &errOut)
	if out.Len() != 0 || len(*logs) != 2 {
		t.Fatalf("out=%q logs=%+v", out.String(), *logs)
	}
	want := []string{
		`certificate login refused: reason=index_unavailable user="alice" keyId="k" endpoint="127.0.0.1 22 127.0.0.1 50321"`,
		`certificate login refused: reason=tunnels_unavailable user="alice" keyId="` + tunnelUser + `:g-active:` + tunnelDev + `\nforged" endpoint="127.0.0.1 22 127.0.0.1 50321"`,
	}
	for i, w := range want {
		if !(*logs)[i].refused || (*logs)[i].line != w {
			t.Fatalf("log %d = %+v, want %q", i, (*logs)[i], w)
		}
	}
}
