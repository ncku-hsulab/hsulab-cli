// Package app is the process entry point: it builds the real dependencies, runs the command
// tree and turns failures into an exit code and a message (JSON when output is for programs).
package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/auth"
	"github.com/ncku-hsulab/hsulab-cli/internal/build"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/root"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/sshcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/config"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
	"github.com/ncku-hsulab/hsulab-cli/internal/update"
)

// Run executes the CLI with args and returns the process exit code.
func Run(ctx context.Context, args []string) int {
	defer i18n.PrepareConsole()()
	f := NewFactory()
	home, _ := os.UserHomeDir()
	if sshcmd.OldCommand(args, home, f.IOStreams.ErrOut) {
		return int(clierr.ExitError)
	}
	return execute(ctx, f, args)
}

// execute runs one command line with f's dependencies.
func execute(ctx context.Context, f *cmdutil.Factory, args []string) int {
	cmd := root.New(f)
	cmd.SetArgs(args)
	cmd.SetIn(f.IOStreams.In)
	cmd.SetOut(f.IOStreams.Out)
	cmd.SetErr(f.IOStreams.ErrOut)
	cmd.SetFlagErrorFunc(flagError)
	unknown := catchUnknownSubcommands(cmd)
	cmd.DisableSuggestions = true // withNextStep suggests, in the hint

	notice := func() string { return "" }
	selected, _, _ := cmd.Find(args)
	if selected == nil || selected.CommandPath() != "hsulab connect doctor" {
		notice = startUpdateNotice(ctx, f, args)
	}
	ran, err := cmd.ExecuteContextC(ctx)
	if message := notice(); message != "" {
		_, _ = fmt.Fprintln(f.IOStreams.ErrOut, message)
	}
	if err == nil {
		err = unknown()
	}
	if err == nil {
		return int(clierr.ExitOK)
	}
	return reportError(f, withNextStep(cmd, ran, args, err))
}

// NewFactory wires production dependencies.
func NewFactory() *cmdutil.Factory {
	streams := iostreams.System()
	httpClient := &http.Client{Timeout: 60 * time.Second}
	loadConfig := sync.OnceValues(config.Load)
	f := &cmdutil.Factory{
		IOStreams: streams,
		Config:    loadConfig,
		HTTP:      func() *http.Client { return httpClient },
		Browser:   openBrowser,
		Now:       time.Now,
	}
	f.Auth = sync.OnceValues(func() (*auth.Manager, error) {
		cfg, err := loadConfig()
		if err != nil {
			return nil, err
		}
		portal, err := config.NormalizeOrigin(cfg.PortalURL())
		if err != nil {
			return nil, err
		}
		store, err := auth.NewStore()
		if err != nil {
			return nil, err
		}
		return auth.NewManager(portal, store, httpClient)
	})
	return f
}

func reportError(f *cmdutil.Factory, err error) int {
	if errors.Is(err, clierr.ErrSilent) {
		return int(clierr.AsError(err).Exit)
	}
	if errors.Is(err, context.Canceled) {
		err = clierr.ErrCanceled
	}
	e := localizeShared(clierr.AsError(err))
	if wantsJSONErrors(f) {
		payload := map[string]any{"code": e.Code, "message": e.Error(), "exitCode": int(e.Exit)}
		if e.Hint != "" {
			payload["hint"] = e.Hint
		}
		if e.Details != nil {
			payload["details"] = e.Details
		}
		encoded, _ := json.Marshal(map[string]any{"error": payload})
		_, _ = fmt.Fprintln(f.IOStreams.ErrOut, string(encoded))
	} else {
		_, _ = fmt.Fprintln(f.IOStreams.ErrOut, msg.T("error_line", output.Sanitize(e.Error(), true)))
		// Structured details (a server's error body, local check results) are for programs:
		// --output json shows them, and HSULAB_DEBUG on a terminal.
		if e.Details != nil && os.Getenv("HSULAB_DEBUG") != "" {
			if encoded, err := json.MarshalIndent(e.Details, "  ", "  "); err == nil {
				_, _ = fmt.Fprintf(f.IOStreams.ErrOut, "  %s\n", encoded)
			}
		}
		if e.Hint != "" {
			_, _ = fmt.Fprintln(f.IOStreams.ErrOut, msg.T("hint_line", output.Sanitize(e.Hint, true)))
		}
	}
	return int(e.Exit)
}

// wantsJSONErrors is true when a program reads the output: JSON/YAML requested, or stderr is
// not a terminal.
func wantsJSONErrors(f *cmdutil.Factory) bool {
	if f.Output.Format == "json" || f.Output.Format == "yaml" || f.Output.JQ != "" {
		return true
	}
	return !f.IOStreams.IsStderrTTY()
}

// startUpdateNotice checks for a newer release in the background, at most once a day and only
// for interactive use. The returned function yields the notice (or "") without blocking long.
func startUpdateNotice(ctx context.Context, f *cmdutil.Factory, args []string) func() string {
	none := func() string { return "" }
	if !build.IsRelease() || !f.IOStreams.IsStderrTTY() || len(args) > 0 && (args[0] == "update" || args[0] == "__complete") {
		return none
	}
	// ssh runs `hsulab connect ssh proxy` and `hsulab connect ssh cert` on the connection's path: they must end at once,
	// so they never wait for the notice.
	if len(args) > 2 && args[0] == "connect" && args[1] == "ssh" && (args[2] == "proxy" || args[2] == "cert") {
		return none
	}
	cfg, err := f.Config()
	if err != nil || !cfg.UpdateNotifierEnabled() {
		return none
	}
	result := make(chan string, 1)
	go func() {
		checkCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		result <- update.Notice(checkCtx, f.HTTP(), build.Version, time.Now())
	}()
	return func() string {
		select {
		case message := <-result:
			return message
		case <-time.After(500 * time.Millisecond):
			return ""
		}
	}
}

// openBrowser hands a URL the CLI built itself (the Portal sign-in page) to the desktop.
func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(context.Background(), "open", url) //nolint:gosec // fixed program; the URL is an argument, not a shell string. The browser outlives the command, so it is not tied to its context.
	case "windows":
		cmd = exec.CommandContext(context.Background(), "rundll32", "url.dll,FileProtocolHandler", url) //nolint:gosec // as above
	default:
		cmd = exec.CommandContext(context.Background(), "xdg-open", url) //nolint:gosec // as above
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
