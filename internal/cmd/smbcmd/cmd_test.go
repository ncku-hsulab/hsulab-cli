package smbcmd

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
)

func TestPortalAccounts(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
		want   string
	}{
		"account":      {200, `{"accounts":[{"service":"ssh","username":"x"},{"service":"smb","username":"hsu_x","passwordUrl":"https://portal.example/nas","folders":[{"name":"home","description":"","access":"READ_WRITE"}]}]}`, "hsu_x"},
		"none":         {200, `{"accounts":[]}`, ""},
		"older Portal": {404, `{"code":"not_found"}`, ""},
		"odd name":     {200, `{"accounts":[{"service":"smb","username":"a\nb"}]}`, ""},
		"not JSON":     {200, `<html>`, ""},
	} {
		env := cmdtest.New(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1/me/machine-accounts/"+machineID {
				t.Errorf("asked %s", r.URL.Path)
			}
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, tc.body)
		}), nil)
		got := ""
		if found := portalAccounts(env.Factory)(t.Context(), machineID); len(found) > 0 {
			got = found[0].Username
		}
		if got != tc.want || env.ErrOut.Len() != 0 {
			t.Errorf("%s: %q, stderr %q", name, got, env.ErrOut)
		}
	}
}

func TestCommandOutput(t *testing.T) {
	e := newEnv(t)
	env := cmdtest.New(t, http.NotFoundHandler(), nil)
	previous := newDeps
	t.Cleanup(func() { newDeps = previous })
	newDeps = func(f *cmdutil.Factory) (*deps, error) { e.f = f; return e.deps, nil }
	env.In.WriteString(secret + "\n")
	if err := env.Run(NewCmd, "setup", "NAS.hsulab.internal", "home", "--username", "hsu_a", "--password-stdin"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"action": "installed"`, `"path": "/Volumes/home"`, `"autostart": true`} {
		if !strings.Contains(env.Out.String(), want) {
			t.Errorf("no %s in %s", want, env.Out)
		}
	}
	env.Factory.Output.Format = "table"
	if err := env.Run(NewCmd, "status"); err != nil || env.Out.String() != "✓  nas/home  /Volumes/home\n" {
		t.Fatalf("status: %q, %v", env.Out, err)
	}
	if err := env.Run(NewCmd, "status", "gpu1"); err != nil || !strings.Contains(env.Out.String(), "hsulab connect smb setup gpu1") {
		t.Fatalf("status of another machine: %q, %v", env.Out, err)
	}
	if err := env.Run(NewCmd, "uninstall", "nas"); err != nil {
		t.Fatal(err)
	}
	if err := env.Run(NewCmd, "setup", "nas", "--password", "x"); err == nil {
		t.Fatal("a password must never be a flag")
	}
}
