// Package elevate is how hsulab runs itself again with root rights on Unix: through sudo, with the absolute path
// of the running binary and the HSULAB_* settings that decide where it talks to.
//
// The person never types `sudo hsulab …`. hsulab usually lives in ~/.local/bin, which is not in sudo's
// secure_path, so `sudo hsulab` answers "command not found". Commands that need root ask sudo themselves with
// the full path (or run directly when they already are root), and only the step that needs root runs as root.
package elevate

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/config"
)

// Executable is the absolute path of the running binary with symlinks resolved, the path sudo runs: never a
// bare "hsulab" that sudo would look up in its own secure_path.
func Executable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return resolve(exe)
}

func resolve(exe string) (string, error) {
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	return filepath.Abs(exe)
}

// passedEnv is the allowlist of HSULAB_* variables a root child receives: the Connect and Portal endpoints, the
// config directory, the credential store, the update-notifier switch and debug output. Any other variable (an
// agent's or a test's) is not forwarded into a root process.
var passedEnv = map[string]bool{
	"HSULAB_CONNECT":            true,
	"HSULAB_PORTAL":             true,
	"HSULAB_CONFIG_DIR":         true,
	"HSULAB_CREDENTIAL_STORE":   true,
	"HSULAB_NO_UPDATE_NOTIFIER": true,
	"HSULAB_DEBUG":              true,
	// The automation account's sign-in, for `machine add`'s re-run as the sudo user. The key is a path; the
	// root steps do not read it.
	"HSULAB_AUTOMATION_KEY":  true,
	"HSULAB_AUTOMATION_USER": true,
}

// Env is the environment that decides which Connect, Portal and CA the child uses, and where its config is: the
// allowlisted HSULAB_* variables, the resolved config directory, and the certificate bundle variables. sudo
// resets the environment (env_reset), so the child receives these as explicit assignments.
func Env() []string {
	var out []string
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); passedEnv[name] {
			out = append(out, kv)
		}
	}
	if dir, err := config.Dir(); err == nil {
		out = append(out, "HSULAB_CONFIG_DIR="+dir)
	}
	for _, k := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if v := os.Getenv(k); v != "" {
			out = append(out, k+"="+v)
		}
	}
	sort.Strings(out)
	return out
}

// SudoArgs is sudo's argument list for running exe with args, with env passed as assignments through env(1). "--"
// keeps exe from being read as a sudo option.
func SudoArgs(exe string, args, env []string) []string {
	out := append([]string{"--", "env"}, env...)
	out = append(out, exe)
	return append(out, args...)
}
