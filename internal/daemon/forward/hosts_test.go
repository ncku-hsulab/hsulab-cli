package forward

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

// goldenLines is the block used by every golden case.
var goldenLines = []HostLine{
	{Addr: "127.77.0.3", Name: "ssh.gpu1.hsulab.internal"},
	{Addr: "127.77.0.2", Name: "jupyter.gpu1.hsulab.internal"},
	{Addr: "127.77.0.4", Name: "jupyter.gpu2.hsulab.internal"},
}

// The golden cases: each input is edited in turn and the result compared with the golden file.
// The eol and the default line ending follow the input, as they do on each platform.
var goldenCases = []struct {
	name    string
	goos    string
	noEOL   bool
	wantEOL string
}{
	{name: "linux-lf", goos: "linux"},
	{name: "linux-no-eol", goos: "linux"},
	{name: "windows-crlf", goos: "windows"},
	{name: "empty", goos: "windows"},
}

func TestHostsGolden(t *testing.T) {
	for _, tc := range goldenCases {
		t.Run(tc.name, func(t *testing.T) {
			in, err := os.ReadFile(filepath.Join("testdata", tc.name+".in"))
			if err != nil {
				t.Fatal(err)
			}
			out, eolAdded, err := EditHosts(in, goldenLines, false, DefaultEOL(tc.goos))
			if err != nil {
				t.Fatal(err)
			}
			golden := filepath.Join("testdata", tc.name+".golden")
			if *update {
				if err := os.WriteFile(golden, out, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(out, want) {
				t.Fatalf("output differs from %s:\n%q\nwant:\n%q", golden, out, want)
			}
			// Removing the block restores the input exactly, on every platform.
			back, eolAfter, err := EditHosts(out, nil, eolAdded, DefaultEOL(tc.goos))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(back, in) || eolAfter {
				t.Fatalf("removal changed the file:\n%q\nwant:\n%q", back, in)
			}
		})
	}
}

// LF files get LF lines and CRLF files get CRLF lines in the block.
func TestHostsLineEndings(t *testing.T) {
	lf, _, _ := EditHosts([]byte("a\n"), goldenLines, false, "\r\n")
	if bytes.Contains(lf, []byte("\r")) {
		t.Fatal("LF file received CR characters")
	}
	crlf, _, _ := EditHosts([]byte("a\r\n"), goldenLines, false, "\n")
	if strings.Count(string(crlf), "\r\n") != strings.Count(string(crlf), "\n") {
		t.Fatal("CRLF file has bare LF line endings")
	}
}

// Applying the same lines twice does not change the file.
func TestHostsIdempotent(t *testing.T) {
	first, eol, err := EditHosts([]byte("x"), goldenLines, false, "\n")
	if err != nil {
		t.Fatal(err)
	}
	second, eol2, err := EditHosts(first, goldenLines, eol, "\n")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) || eol != eol2 {
		t.Fatalf("second apply changed the file:\n%q\n%q", first, second)
	}
}

// Lines are written in name order, so the block does not depend on map or insertion order.
func TestHostsStableOrder(t *testing.T) {
	a, _, _ := EditHosts(nil, goldenLines, false, "\n")
	rev := []HostLine{goldenLines[2], goldenLines[1], goldenLines[0]}
	b, _, _ := EditHosts(nil, rev, false, "\n")
	if !bytes.Equal(a, b) {
		t.Fatalf("order changed the block:\n%s\n%s", a, b)
	}
}

// A BEGIN line without END leaves the file alone: guessing the block end could remove user lines.
func TestHostsUnterminatedBlockUntouched(t *testing.T) {
	in := []byte("127.0.0.1 localhost\n" + BeginMarker + "\n127.77.0.2 jupyter.gpu1.hsulab.internal\n")
	out, _, err := EditHosts(in, nil, false, "\n")
	if err == nil {
		t.Fatal("expected ErrBlockUnterminated")
	}
	if out != nil {
		t.Fatal("output returned for an unterminated block")
	}
	if !strings.Contains(err.Error(), "END") {
		t.Fatalf("error does not explain the problem: %v", err)
	}
}

// A file with no line ending at the end gets one added for the block and the removal takes it
// back out, so uninstall leaves the bytes as they were.
func TestUninstallByteIdentical(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts")
	original := []byte("127.0.0.1 localhost")
	if err := os.WriteFile(path, original, 0o644); err != nil {
		t.Fatal(err)
	}
	h := HostsFile{Path: path, GOOS: "linux"}
	state := false
	changed, state, err := h.Update(goldenLines, state)
	if err != nil || !changed || !state {
		t.Fatalf("apply: changed=%v eolAdded=%v err=%v", changed, state, err)
	}
	changed, state, err = h.Update(nil, state)
	if err != nil || !changed || state {
		t.Fatalf("remove: changed=%v eolAdded=%v err=%v", changed, state, err)
	}
	got, _ := os.ReadFile(path)
	if !bytes.Equal(got, original) {
		t.Fatalf("uninstall changed the file:\n%q\nwant\n%q", got, original)
	}
}

// Removing when nothing was ever added does not write the file at all.
func TestHostsRemoveWithoutBlockIsNoop(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts")
	if err := os.WriteFile(path, []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	changed, _, err := HostsFile{Path: path, GOOS: "linux"}.Update(nil, false)
	if err != nil || changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
}

// A crash before the rename leaves a temporary file and the old hosts file. Recovery removes the
// temporary file and rebuilds the block from the state.
func TestHostsCrashRecovery(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts")
	stale := []byte("127.0.0.1 localhost\n" + BeginMarker + "\n127.77.0.9 old.gone.hsulab.internal\n" + EndMarker + "\n")
	if err := os.WriteFile(path, stale, 0o644); err != nil {
		t.Fatal(err)
	}
	leftover := filepath.Join(dir, ".hosts.hsulab-tmp-123")
	if err := os.WriteFile(leftover, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	CleanupTemp(path)
	if _, err := os.Stat(leftover); !os.IsNotExist(err) {
		t.Fatal("temporary file from the crash was not removed")
	}
	changed, _, err := HostsFile{Path: path, GOOS: "linux"}.Update(goldenLines, false)
	if err != nil || !changed {
		t.Fatalf("rebuild: changed=%v err=%v", changed, err)
	}
	got, _ := os.ReadFile(path)
	if bytes.Contains(got, []byte("old.gone")) || !bytes.Contains(got, []byte("jupyter.gpu1.hsulab.internal")) {
		t.Fatalf("block not rebuilt from state:\n%s", got)
	}
	if strings.Count(string(got), BeginMarker) != 1 {
		t.Fatal("more than one managed block after rebuild")
	}
}

func TestHostsPaths(t *testing.T) {
	if got := HostsPath("linux", "/root"); got != filepath.Join("/root", "etc", "hosts") {
		t.Fatalf("linux path = %s", got)
	}
	if got := HostsPath("windows", "/root"); got != filepath.Join("/root", "System32", "drivers", "etc", "hosts") {
		t.Fatalf("windows path = %s", got)
	}
	if DefaultEOL("windows") != "\r\n" || DefaultEOL("darwin") != "\n" {
		t.Fatal("default line endings are wrong")
	}
}

// A machine or service name that is not a DNS label never reaches the hosts file. Each hostile name
// makes EditHosts fail, and the content it was given is not written (the function returns no bytes).
func TestHostsRefusesInjectedNames(t *testing.T) {
	base := []byte("127.0.0.1 localhost\n")
	bad := []string{
		"gpu1\n127.0.0.1 evil.example.com",
		"gpu1 127.0.0.1 evil." + Suffix,
		"gpu1#x." + Suffix,
		"gpu1\r\n127.0.0.2 evil." + Suffix,
		"evil.example.com",
		"-gpu1." + Suffix,
		"gpu1..x." + Suffix,
		"UPPER." + Suffix,
		"x" + "\x00" + "." + Suffix,
	}
	for _, name := range bad {
		out, _, err := EditHosts(base, []HostLine{{Addr: "127.77.0.2", Name: name}}, false, "\n")
		if err == nil {
			t.Fatalf("hosts name %q accepted: %q", name, out)
		}
		if out != nil {
			t.Fatalf("hosts name %q produced output %q", name, out)
		}
	}
	// A bad address is refused too: the address is written into the same line.
	if _, _, err := EditHosts(base, []HostLine{{Addr: "127.0.0.1\n10.0.0.1", Name: "gpu1." + Suffix}}, false, "\n"); err == nil {
		t.Fatal("hosts address with a newline accepted")
	}
	// Valid names still render.
	out, _, err := EditHosts(base, []HostLine{{Addr: "127.77.0.2", Name: "jupyter.gpu1." + Suffix}}, false, "\n")
	if err != nil || !bytes.Contains(out, []byte("127.77.0.2 jupyter.gpu1."+Suffix)) {
		t.Fatalf("valid name not rendered: %q %v", out, err)
	}
}
