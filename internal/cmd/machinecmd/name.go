package machinecmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// machineNamePattern is the DNS-label rule that Connect applies to machine names (PROTOCOL.md, section 2).
var machineNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$`)

// maxMachineName is the longest machine name the rule above allows.
const maxMachineName = 40

// maxNameAttempts bounds how often enrollment retries after Connect reports a name as taken.
const maxNameAttempts = 5

// computerName returns the macOS ComputerName (the name in System Settings), or "" elsewhere or when
// scutil fails. It is a variable so tests can replace it.
var computerName = func() string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	out, err := exec.Command("scutil", "--get", "ComputerName").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// validMachineName reports whether name is a valid machine name.
func validMachineName(name string) bool { return machineNamePattern.MatchString(name) }

// nameFromHostname derives a machine name from a host name. Only the first label is kept, so
// "gpu1.lab.local" becomes "gpu1".
func nameFromHostname(host string) string {
	first, _, _ := strings.Cut(strings.TrimSpace(host), ".")
	return sanitizeMachineName(first)
}

// sanitizeMachineName turns any text into a valid machine name, or "" when nothing usable is left.
// Accents are folded to ASCII, apostrophes are dropped, every other run of characters outside
// [a-z0-9] becomes one "-", and the result is cut to the length limit.
func sanitizeMachineName(s string) string {
	var b strings.Builder
	pendingDash := false
	for _, r := range norm.NFKD.String(s) {
		if unicode.Is(unicode.Mn, r) {
			continue // combining mark: "é" becomes "e"
		}
		r = unicode.ToLower(r)
		switch {
		case r == '\'' || r == '’' || r == '‘' || r == '`' || r == 'ʼ':
			continue
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			if pendingDash && b.Len() > 0 {
				b.WriteByte('-')
			}
			pendingDash = false
			b.WriteRune(r)
		default:
			pendingDash = true
		}
	}
	out := b.String()
	if len(out) > maxMachineName {
		out = strings.TrimRight(out[:maxMachineName], "-")
	}
	return out
}

// defaultLocalNameFrom picks the default name of this computer: the friendly ComputerName when it
// gives a valid name, otherwise the host name.
func defaultLocalNameFrom(computer, host string) string {
	if name := sanitizeMachineName(computer); name != "" {
		return name
	}
	return nameFromHostname(host)
}

// defaultLocalName is the default name of this computer.
func defaultLocalName() string {
	host, _ := os.Hostname()
	return defaultLocalNameFrom(computerName(), host)
}

// freeName returns base when no machine has it, otherwise the first of base-2, base-3, ... that is free.
// The base is shortened when the suffix would push the name past the length limit.
func freeName(base string, taken map[string]bool) string {
	if !taken[base] {
		return base
	}
	for n := 2; ; n++ {
		suffix := fmt.Sprintf("-%d", n)
		stem := base
		if limit := maxMachineName - len(suffix); len(stem) > limit {
			stem = strings.TrimRight(stem[:limit], "-")
		}
		if candidate := stem + suffix; !taken[candidate] {
			return candidate
		}
	}
}

// isNameConflict reports whether Connect refused an enrollment because it already holds the name.
// A name renamed away within 30 days is reserved too, so it counts.
func isNameConflict(err error) bool {
	var ce *clierr.Error
	if !errors.As(err, &ce) {
		return false
	}
	return ce.Code == "machine_name_taken" || ce.Code == "machine_name_recent"
}

// nameChooser picks the name of a new machine when the user did not pass --name.
type nameChooser struct {
	streams     *iostreams.IOStreams
	interactive bool
	// listed returns the names of the caller's machines. It is nil when the caller has no Portal
	// sign-in (method A), and then Connect's conflict answer is the only check.
	listed func(context.Context) (map[string]bool, error)
	taken  map[string]bool
	loaded bool
	reader *bufio.Reader
}

// newNameChooser prompts only on a terminal without --yes; everywhere else it takes the default.
func newNameChooser(streams *iostreams.IOStreams, yes bool, listed func(context.Context) (map[string]bool, error)) *nameChooser {
	return &nameChooser{
		streams:     streams,
		interactive: !yes && streams.CanPrompt(),
		listed:      listed,
		taken:       map[string]bool{},
	}
}

// reject records a name that Connect refused, so later choices avoid it.
func (c *nameChooser) reject(name string) { c.taken[name] = true }

// takenNames loads the caller's machine names once and returns every name known to be taken.
func (c *nameChooser) takenNames(ctx context.Context) (map[string]bool, error) {
	if !c.loaded && c.listed != nil {
		names, err := c.listed(ctx)
		if err != nil {
			return nil, err
		}
		for n := range names {
			c.taken[n] = true
		}
		c.loaded = true
	}
	return c.taken, nil
}

// choose returns the name for the new machine. def is the derived default, or "" when no valid name
// could be derived from the computer's name or host name.
func (c *nameChooser) choose(ctx context.Context, def string) (string, error) {
	taken, err := c.takenNames(ctx)
	if err != nil {
		return "", err
	}
	clash := ""
	if def != "" && taken[def] {
		clash = def
		def = freeName(def, taken)
	}
	if c.interactive {
		if clash != "" {
			_, _ = fmt.Fprintf(c.streams.ErrOut, "機器名稱 %s 已被使用，建議 %s。\n", clash, def)
		}
		return c.ask(def, taken)
	}
	if def == "" {
		return "", clierr.UsageError("無法從電腦名稱或主機名稱產生機器名稱，請用 --name 指定，例如 --name gpu1")
	}
	if clash != "" {
		cmdutil.Status(c.streams, "使用機器名稱 %s（%s 已被使用；可用 --name 指定）", def, clash)
	} else {
		cmdutil.Status(c.streams, "使用機器名稱 %s（可用 --name 指定）", def)
	}
	return def, nil
}

// ask prompts until the user enters a valid, free name. Enter accepts def.
func (c *nameChooser) ask(def string, taken map[string]bool) (string, error) {
	if c.reader == nil {
		c.reader = bufio.NewReader(c.streams.In)
	}
	for {
		if def == "" {
			_, _ = fmt.Fprint(c.streams.ErrOut, "機器名稱: ")
		} else {
			_, _ = fmt.Fprintf(c.streams.ErrOut, "機器名稱 (%s): ", def)
		}
		line, err := c.reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		if errors.Is(err, io.EOF) && line == "" {
			return "", clierr.ErrCanceled
		}
		input := strings.TrimSpace(line)
		if input == "" {
			input = def
		}
		switch {
		case input == "":
			_, _ = fmt.Fprintln(c.streams.ErrOut, "請輸入機器名稱。")
		case !validMachineName(input):
			_, _ = fmt.Fprintln(c.streams.ErrOut, "機器名稱只能使用小寫英文字母、數字與連字號（-），不能以連字號開頭或結尾，長度為 1 到 40 個字元。")
		case taken[input]:
			def = freeName(input, taken)
			_, _ = fmt.Fprintf(c.streams.ErrOut, "機器名稱 %s 已被使用，建議 %s。\n", input, def)
		default:
			return input, nil
		}
	}
}

// listedMachineNames reads the names of the caller's own machines from Connect.
func listedMachineNames(api *connectapi.ClientWithResponses) func(context.Context) (map[string]bool, error) {
	return func(ctx context.Context) (map[string]bool, error) {
		scope := connectapi.Mine
		resp, err := api.ListMachinesWithResponse(ctx, &connectapi.ListMachinesParams{Scope: &scope})
		if err != nil {
			return nil, err
		}
		if resp.JSON200 == nil {
			return nil, apiError(resp.StatusCode(), resp.Body)
		}
		names := make(map[string]bool, len(resp.JSON200.Items))
		for _, m := range resp.JSON200.Items {
			names[m.Name] = true
		}
		return names, nil
	}
}

// chooseSSHName chooses the name of a machine enrolled over SSH. The default comes from the remote
// machine's host name, not from this computer.
func chooseSSHName(ctx context.Context, ssh sshRunner, api *connectapi.ClientWithResponses, streams *iostreams.IOStreams, yes bool, target string) (string, error) {
	host, err := remoteHostname(ctx, ssh, target)
	if err != nil {
		return "", err
	}
	return newNameChooser(streams, yes, listedMachineNames(api)).choose(ctx, nameFromHostname(host))
}

// remoteHostname reads the host name of the target over SSH.
func remoteHostname(ctx context.Context, ssh sshRunner, target string) (string, error) {
	if !sshTargetPattern.MatchString(target) {
		return "", clierr.UsageError("--ssh must be user@host or host, got %q", target)
	}
	out, err := ssh.Run(ctx, target, "hostname", nil, false)
	if err != nil {
		return "", &clierr.Error{
			Exit: clierr.ExitError, Code: "ssh_hostname_failed",
			Message: "讀取 " + target + " 的主機名稱失敗",
			Hint:    "請用 --name 指定機器名稱", Err: err,
		}
	}
	return strings.TrimSpace(string(out)), nil
}

// enrollLocalNamed enrolls this computer without --name. Method A has no Portal sign-in, so the
// check is Connect's answer: when it reports the name as taken, the next name is chosen and the
// enrollment is retried. Connect refuses before it shows a device code, so nothing is left behind.
func enrollLocalNamed(ctx context.Context, f *cmdutil.Factory, kind, joinSecret string, yes bool) (enrollResult, error) {
	chooser := newNameChooser(f.IOStreams, yes, nil)
	def := defaultLocalName()
	for attempt := 1; ; attempt++ {
		name, err := chooser.choose(ctx, def)
		if err != nil {
			return enrollResult{}, err
		}
		res, err := enrollLocal(ctx, f, name, kind, joinSecret, yes)
		if err == nil || !isNameConflict(err) || attempt >= maxNameAttempts {
			return res, err
		}
		chooser.reject(name)
		def = name
	}
}
