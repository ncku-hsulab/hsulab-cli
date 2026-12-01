package machinecmd

import (
	"slices"
	"strings"
	"testing"
)

// Only the allowlisted HSULAB_* variables cross into the sudo child; any other HSULAB_* variable stays here.
func TestHsulabEnvPassesOnlyAllowlistedVariables(t *testing.T) {
	t.Setenv("HSULAB_PORTAL", "https://portal.example.test")
	t.Setenv("HSULAB_CONNECT", "https://connect.example.test")
	t.Setenv("HSULAB_DEBUG", "1")
	t.Setenv("HSULAB_UNRELATED_SECRET", "must-not-pass")
	t.Setenv("HSULAB_AGENT_KEEP_CONSOLE", "1")
	env := hsulabEnv()
	for _, want := range []string{"HSULAB_PORTAL=https://portal.example.test", "HSULAB_CONNECT=https://connect.example.test", "HSULAB_DEBUG=1"} {
		if !slices.Contains(env, want) {
			t.Fatalf("%s not passed; env = %v", want, env)
		}
	}
	for _, kv := range env {
		if strings.HasPrefix(kv, "HSULAB_UNRELATED_SECRET=") || strings.HasPrefix(kv, "HSULAB_AGENT_KEEP_CONSOLE=") {
			t.Fatalf("non-allowlisted variable passed to the root child: %s", kv)
		}
	}
}
