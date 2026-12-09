package sshcmd

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// blockV0119 is the block hsulab 0.1.19 wrote. It ends inside its Match section, so every line after
// it became conditional on *.ssh.hsulab.internal.
const blockV0119 = "# BEGIN hsulab (managed)\n" +
	"Host *.ssh.hsulab.internal\n" +
	"  ProxyCommand hsulab connect ssh proxy %h %p %r\n" +
	"  UserKnownHostsFile ~/.config/hsulab/ssh/known_hosts\n" +
	"  StrictHostKeyChecking yes\n" +
	`Match host *.ssh.hsulab.internal exec "hsulab connect ssh cert --ensure %h %r"` + "\n" +
	"  CertificateFile ~/.config/hsulab/ssh/id_ed25519-cert.pub\n" +
	"  IdentityFile ~/.config/hsulab/ssh/id_ed25519\n" +
	"# END hsulab\n\n"

func TestBlockEndsInTheUnconditionalContext(t *testing.T) {
	lines := strings.Split(strings.TrimSpace(Block(DefaultCommand, testKeyDir)), "\n")
	if got := lines[len(lines)-2]; got != "Match all" {
		t.Fatalf("line before the end marker = %q, want Match all", got)
	}
}

func TestSetupRepairsTheV0119Block(t *testing.T) {
	user := "# Added by OrbStack\nInclude ~/.orbstack/ssh/config\n\nInclude ~/.ssh/config.d/*\n"
	fixed := InstallBlock([]byte(blockV0119+user), DefaultCommand, testKeyDir)
	if want := Block(DefaultCommand, testKeyDir) + user; string(fixed) != want {
		t.Fatalf("repaired config:\n%s\nwant:\n%s", fixed, want)
	}
	if back, ok := RemoveBlock(fixed); !ok || string(back) != user {
		t.Fatalf("uninstall after repair = %q", back)
	}
}

func TestBlockQuotesPathsWithSpaces(t *testing.T) {
	b := Block(DefaultCommand, "/Users/Alice Smith/.config/hsulab/ssh")
	for _, want := range []string{
		`  IdentityFile "/Users/Alice Smith/.config/hsulab/ssh/id_ed25519"`,
		`  CertificateFile "/Users/Alice Smith/.config/hsulab/ssh/certs/%h-%r-cert.pub"`,
	} {
		if !strings.Contains(b, want+"\n") {
			t.Errorf("block lacks %q:\n%s", want, b)
		}
	}
	if b := Block(DefaultCommand, "/srv/100%/ssh"); !strings.Contains(b, "/srv/100%%/ssh/id_ed25519") {
		t.Errorf("a literal %% is not escaped:\n%s", b)
	}
}

func TestBlockCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX paths")
	}
	for path, want := range map[string]string{
		"/Users/a/.local/bin/hsulab":  "/Users/a/.local/bin/hsulab",
		"/usr/local/bin/hsulab":       "/usr/local/bin/hsulab",
		"/Users/a b/bin/hsulab":       DefaultCommand, // ssh_config would split it
		"/opt/100%/hsulab":            DefaultCommand, // % is an ssh token
		"hsulab":                      DefaultCommand,
		"":                            DefaultCommand,
		"/tmp/go-build123/exe/hsulab": "/tmp/go-build123/exe/hsulab",
	} {
		if got := BlockCommand(path); got != want {
			t.Errorf("BlockCommand(%q) = %q, want %q", path, got, want)
		}
	}
}

// TestSetupLeavesOtherHostsUnchanged parses a config with OpenSSH (`ssh -G`) before and after setup.
// Every host outside *.ssh.hsulab.internal, including hosts that come from Include files and options
// outside any Host section, must resolve exactly as before. The 0.1.19 block is checked too, so the test
// is known to catch the bug it guards against.
func TestSetupLeavesOtherHostsUnchanged(t *testing.T) {
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh is not installed")
	}
	dir := t.TempDir()
	incDir := filepath.Join(dir, "config.d")
	if err := os.MkdirAll(incDir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	orb := write("orbstack.conf", "Host orb\n  HostName 127.0.0.1\n  Port 32222\n  User default\n")
	write("config.d/k3s.conf", "Host k3s\n  HostName 10.70.50.1\n  User ops\n  IdentityFile ~/.ssh/k3s_key\n")
	user := "# Added by OrbStack: must be at the top of ssh_config\n" +
		"Include " + orb + "\n\n" +
		"Include " + filepath.Join(incDir, "*") + "\n" +
		"ServerAliveInterval 17\n" +
		"Host github.com\n  User git\n" +
		"Host *\n  ForwardAgent no\n  IdentityFile ~/.ssh/id_user\n"
	hosts := []string{"orb", "k3s", "github.com", "plain.example"}

	resolve := func(config, host string) string {
		t.Helper()
		cfg := write("config", config)
		cmd := exec.CommandContext(t.Context(), sshBin, "-G", "-F", cfg, host)
		cmd.Env = append(os.Environ(), "HOME="+dir)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("ssh -G %s: %v\n%s", host, err, out)
		}
		// Windows OpenSSH ends lines with CRLF.
		return strings.ReplaceAll(string(out), "\r\n", "\n")
	}
	before := map[string]string{}
	for _, h := range hosts {
		before[h] = resolve(user, h)
	}
	installed := string(InstallBlock([]byte(user), "/usr/bin/true", testKeyDir))
	for _, h := range hosts {
		if got := resolve(installed, h); got != before[h] {
			t.Errorf("ssh -G %s changed after setup:\n%s", h, lineDiff(before[h], got))
		}
	}
	// The block applies to HsuLab hosts, ahead of the user's Host * (ssh keeps the first value).
	own := resolve(installed, "gpu-lab.ssh.hsulab.internal")
	wants := []string{
		"proxycommand /usr/bin/true connect ssh proxy %h %p %r",
		"stricthostkeychecking true",
		"userknownhostsfile " + testKeyDir + "/known_hosts",
	}
	// The Match exec section needs /usr/bin/true to run, which Windows does not have.
	if runtime.GOOS != "windows" {
		wants = append(wants, "identitiesonly yes")
	}
	for _, want := range wants {
		if !strings.Contains(own, want+"\n") {
			t.Errorf("ssh -G for a HsuLab host lacks %q:\n%s", want, own)
		}
	}
	// The 0.1.19 block hid the Include lines from every other host.
	if broken := resolve(blockV0119+user, "k3s"); broken == before["k3s"] {
		t.Error("the 0.1.19 block should change how k3s resolves; the check cannot see the bug")
	}
}

// lineDiff lists the lines only one side has.
func lineDiff(a, b string) string {
	var out bytes.Buffer
	in := func(s, line string) bool { return strings.Contains("\n"+s, "\n"+line+"\n") }
	for _, l := range strings.Split(a, "\n") {
		if l != "" && !in(b, l) {
			out.WriteString("- " + l + "\n")
		}
	}
	for _, l := range strings.Split(b, "\n") {
		if l != "" && !in(a, l) {
			out.WriteString("+ " + l + "\n")
		}
	}
	return out.String()
}
