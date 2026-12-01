package machinecmd

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

func TestSanitizeMachineName(t *testing.T) {
	long := strings.Repeat("a", 60)
	cases := map[string]string{
		"Henry's MacBook Pro":    "henrys-macbook-pro",
		"MacBook-Pro-2":          "macbook-pro-2",
		"Café Lab":               "cafe-lab",
		"Dr. Lee’s Mac":          "dr-lees-mac",
		"  --gpu_01--  ":         "gpu-01",
		"2nd-floor-gpu":          "2nd-floor-gpu",
		"陳小明的 MacBook":           "macbook",
		"":                       "",
		"!!!":                    "",
		"陳小明":                    "",
		long:                     strings.Repeat("a", 40),
		strings.Repeat("a-", 30): strings.Repeat("a-", 19) + "a",
		"ＧＰＵ１":                   "gpu1",
	}
	for in, want := range cases {
		if got := sanitizeMachineName(in); got != want {
			t.Errorf("sanitizeMachineName(%q) = %q, want %q", in, got, want)
		}
		if got := sanitizeMachineName(in); got != "" && !validMachineName(got) {
			t.Errorf("sanitizeMachineName(%q) = %q is not a valid name", in, got)
		}
	}
}

func TestNameFromHostnameKeepsFirstLabel(t *testing.T) {
	cases := map[string]string{
		"gpu1.lab.local":      "gpu1",
		"MacBook-Pro-2.local": "macbook-pro-2",
		"gpu1.":               "gpu1",
		".local":              "",
		"":                    "",
		"  node7\n":           "node7",
	}
	for in, want := range cases {
		if got := nameFromHostname(in); got != want {
			t.Errorf("nameFromHostname(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDefaultLocalNamePrefersComputerName(t *testing.T) {
	if got := defaultLocalNameFrom("Henry's MacBook Pro", "mbp.local"); got != "henrys-macbook-pro" {
		t.Errorf("computer name: got %q", got)
	}
	if got := defaultLocalNameFrom("陳小明", "gpu1.lab.local"); got != "gpu1" {
		t.Errorf("fallback to hostname: got %q", got)
	}
	if got := defaultLocalNameFrom("", ""); got != "" {
		t.Errorf("nothing usable: got %q", got)
	}
}

func TestFreeNameSuggestsFirstFreeSuffix(t *testing.T) {
	taken := map[string]bool{"gpu1": true, "gpu1-2": true}
	if got := freeName("gpu1", map[string]bool{}); got != "gpu1" {
		t.Errorf("free base: got %q", got)
	}
	if got := freeName("gpu1", taken); got != "gpu1-3" {
		t.Errorf("want gpu1-3, got %q", got)
	}
	// A base that is already at the length limit keeps the result within 40 characters.
	base := strings.Repeat("b", 40)
	got := freeName(base, map[string]bool{base: true})
	if len(got) > maxMachineName || !validMachineName(got) || got != strings.Repeat("b", 38)+"-2" {
		t.Errorf("long base: got %q", got)
	}
}

func TestIsNameConflictRecognisesConnectCodes(t *testing.T) {
	if !isNameConflict(&clierr.Error{Code: "machine_name_taken"}) || !isNameConflict(&clierr.Error{Code: "machine_name_recent"}) {
		t.Error("name codes must count as conflicts")
	}
	if isNameConflict(&clierr.Error{Code: "machine_key_taken"}) || isNameConflict(errors.New("boom")) || isNameConflict(nil) {
		t.Error("other errors must not count as name conflicts")
	}
}

func TestChooserInteractiveEnterAcceptsDefault(t *testing.T) {
	t.Setenv("CI", "")
	t.Setenv("HSULAB_NO_TTY", "")
	streams, feed := iostreams.NewFeeder()
	defer feed.End()
	type result struct {
		got string
		err error
	}
	done := make(chan result, 1)
	go func() {
		got, err := newNameChooser(streams, false, nil).choose(context.Background(), "henrys-macbook-pro")
		done <- result{got, err}
	}()
	if err := feed.Answer("機器名稱 (henrys-macbook-pro)", ""); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil || r.got != "henrys-macbook-pro" {
		t.Fatalf("got %q, %v", r.got, r.err)
	}
	if prompt := streams.ErrOut.(interface{ String() string }).String(); prompt != "機器名稱 (henrys-macbook-pro): " {
		t.Errorf("prompt = %q", prompt)
	}
}

func TestChooserInteractiveTakenNameSuggestsSuffix(t *testing.T) {
	t.Setenv("CI", "")
	t.Setenv("HSULAB_NO_TTY", "")
	streams, feed := iostreams.NewFeeder()
	defer feed.End()
	listed := func(context.Context) (map[string]bool, error) { return map[string]bool{"gpu1": true}, nil }
	type result struct {
		got string
		err error
	}
	done := make(chan result, 1)
	go func() {
		got, err := newNameChooser(streams, false, listed).choose(context.Background(), "gpu1")
		done <- result{got, err}
	}()
	// The default is taken, so the prompt offers -2; Enter accepts it.
	if err := feed.Answer("機器名稱 (gpu1-2)", ""); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil || r.got != "gpu1-2" {
		t.Fatalf("got %q, %v", r.got, r.err)
	}
	if out := streams.ErrOut.(interface{ String() string }).String(); !strings.Contains(out, "機器名稱 gpu1 已被使用，建議 gpu1-2。") || !strings.Contains(out, "機器名稱 (gpu1-2): ") {
		t.Errorf("output = %q", out)
	}
}

func TestChooserInteractiveRejectsInvalidAndTakenInput(t *testing.T) {
	t.Setenv("CI", "")
	t.Setenv("HSULAB_NO_TTY", "")
	streams, feed := iostreams.NewFeeder()
	defer feed.End()
	listed := func(context.Context) (map[string]bool, error) { return map[string]bool{"gpu1": true}, nil }
	type result struct {
		got string
		err error
	}
	done := make(chan result, 1)
	go func() {
		got, err := newNameChooser(streams, false, listed).choose(context.Background(), "")
		done <- result{got, err}
	}()
	for _, line := range []struct{ prompt, answer string }{
		{"機器名稱:", "Bad Name"},
		{"機器名稱:", "-lab"},
		{"機器名稱:", "gpu1"},
		{"機器名稱 (gpu1-2)", "lab-7"},
	} {
		if err := feed.Answer(line.prompt, line.answer); err != nil {
			t.Fatal(err)
		}
	}
	r := <-done
	if r.err != nil || r.got != "lab-7" {
		t.Fatalf("got %q, %v", r.got, r.err)
	}
	out := streams.ErrOut.(interface{ String() string }).String()
	if strings.Count(out, "只能使用小寫英文字母") != 2 {
		t.Errorf("expected two invalid-name errors, output = %q", out)
	}
	if !strings.Contains(out, "機器名稱 gpu1 已被使用，建議 gpu1-2。") {
		t.Errorf("expected taken suggestion, output = %q", out)
	}
}

func TestChooserInteractiveEOFCancels(t *testing.T) {
	t.Setenv("CI", "")
	t.Setenv("HSULAB_NO_TTY", "")
	streams, _, _, _ := iostreams.Test()
	streams.SetTTY(true)
	_, err := newNameChooser(streams, false, nil).choose(context.Background(), "gpu1")
	if !errors.Is(err, clierr.ErrCanceled) {
		t.Fatalf("want canceled, got %v", err)
	}
}

func TestChooserNonInteractiveUsesDefault(t *testing.T) {
	streams, _, _, errOut := iostreams.Test() // no terminal
	got, err := newNameChooser(streams, false, nil).choose(context.Background(), "henrys-macbook-pro")
	if err != nil || got != "henrys-macbook-pro" {
		t.Fatalf("got %q, %v", got, err)
	}
	if line := errOut.String(); line != "使用機器名稱 henrys-macbook-pro（可用 --name 指定）\n" {
		t.Errorf("line = %q", line)
	}
}

func TestChooserNonInteractiveYesOnTerminalStillUsesDefault(t *testing.T) {
	t.Setenv("CI", "")
	t.Setenv("HSULAB_NO_TTY", "")
	streams, _, _, errOut := iostreams.Test()
	streams.SetTTY(true)
	listed := func(context.Context) (map[string]bool, error) { return map[string]bool{"gpu1": true}, nil }
	got, err := newNameChooser(streams, true, listed).choose(context.Background(), "gpu1")
	if err != nil || got != "gpu1-2" {
		t.Fatalf("got %q, %v", got, err)
	}
	if line := errOut.String(); line != "使用機器名稱 gpu1-2（gpu1 已被使用；可用 --name 指定）\n" {
		t.Errorf("line = %q", line)
	}
}

func TestChooserNonInteractiveWithoutDefaultFailsWithHint(t *testing.T) {
	streams, _, _, _ := iostreams.Test()
	_, err := newNameChooser(streams, false, nil).choose(context.Background(), "")
	var ce *clierr.Error
	if !errors.As(err, &ce) || ce.Exit != clierr.ExitUsage || !strings.Contains(ce.Message, "--name") {
		t.Fatalf("want usage error naming --name, got %v", err)
	}
}

func TestChooserMethodAUsesRejectedNameFeedback(t *testing.T) {
	streams, _, _, errOut := iostreams.Test()
	chooser := newNameChooser(streams, false, nil)
	chooser.reject("gpu1")
	got, err := chooser.choose(context.Background(), "gpu1")
	if err != nil || got != "gpu1-2" {
		t.Fatalf("got %q, %v", got, err)
	}
	if !strings.Contains(errOut.String(), "gpu1 已被使用") {
		t.Errorf("output = %q", errOut.String())
	}
}

// hostnameSSH answers only the hostname command, as the remote machine would.
type hostnameSSH struct {
	host     string
	targets  []string
	commands []string
}

func (h *hostnameSSH) Run(_ context.Context, target, command string, _ []byte, _ bool) ([]byte, error) {
	h.targets = append(h.targets, target)
	h.commands = append(h.commands, command)
	if command == "hostname" {
		return []byte(h.host + "\n"), nil
	}
	return nil, nil
}

func listMachinesServer(t *testing.T, names ...string) *connectapi.ClientWithResponses {
	t.Helper()
	items := make([]map[string]any, 0, len(names))
	for _, n := range names {
		items = append(items, map[string]any{"id": testMachineID, "name": n, "kind": "PERSONAL", "online": false, "policyVersion": 1, "mine": true, "permissions": []any{}, "addresses": []any{}, "services": []any{}, "grants": []any{}})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/machines", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	api, err := connectapi.NewClientWithResponses(srv.URL + "/api/v1")
	if err != nil {
		t.Fatal(err)
	}
	return api
}

func TestSSHNameUsesRemoteHostnameAndSkipsTakenNames(t *testing.T) {
	ssh := &hostnameSSH{host: "gpu1.lab.example.edu"}
	api := listMachinesServer(t, "gpu1")
	streams, _, _, errOut := iostreams.Test() // non-interactive
	got, err := chooseSSHName(context.Background(), ssh, api, streams, true, "ops@gpu1.example.edu")
	if err != nil {
		t.Fatal(err)
	}
	if got != "gpu1-2" {
		t.Errorf("name = %q, want gpu1-2 (gpu1 is already the user's machine)", got)
	}
	if len(ssh.commands) != 1 || ssh.commands[0] != "hostname" || ssh.targets[0] != "ops@gpu1.example.edu" {
		t.Errorf("ssh calls = %v on %v; want one hostname call on the target", ssh.commands, ssh.targets)
	}
	if !strings.Contains(errOut.String(), "使用機器名稱 gpu1-2") {
		t.Errorf("output = %q", errOut.String())
	}
}

func TestSSHNameFailsWhenRemoteHostnameUnavailable(t *testing.T) {
	ssh := &hostnameSSH{host: ""}
	api := listMachinesServer(t)
	streams, _, _, _ := iostreams.Test()
	_, err := chooseSSHName(context.Background(), ssh, api, streams, true, "ops@gpu1")
	var ce *clierr.Error
	if !errors.As(err, &ce) || ce.Exit != clierr.ExitUsage || !strings.Contains(ce.Message, "--name") {
		t.Fatalf("want a usage error suggesting --name, got %v", err)
	}
}

func TestSSHHostnameRejectsOptionLikeTarget(t *testing.T) {
	ssh := &hostnameSSH{host: "gpu1"}
	if _, err := remoteHostname(context.Background(), ssh, "-oProxyCommand=evil"); err == nil {
		t.Fatal("expected rejection")
	}
	if len(ssh.commands) != 0 {
		t.Errorf("no command must run for a bad target, got %v", ssh.commands)
	}
}
