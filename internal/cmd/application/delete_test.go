package application

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

const appID = "6a7d0b8e-6f6e-4b8a-9b63-0f0c2b8f6a12"

type fakeApps struct {
	mu       sync.Mutex
	deleted  bool
	warnings string
}

func (p *fakeApps) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == appsPath:
		_, _ = io.WriteString(w, `[{"id":"`+appID+`","slug":"route-notebook","name":"Notebook","type":"FORWARD_AUTH","url":"https://notebook.apps.hsulab.net/",
			"enabled":true,"listed":true,"roles":[],"directoryRoles":[],"category":"x","description":"","sortOrder":0,"oidcClientId":null}]`)
	case r.Method == http.MethodGet && r.URL.Path == appsPath+"/"+appID+"/deletion":
		_, _ = io.WriteString(w, `{"app":{"id":"`+appID+`","slug":"route-notebook","name":"Notebook","type":"FORWARD_AUTH"},
			"route":{"id":"6a7d0b8e-6f6e-4b8a-9b63-0f0c2b8f6a13","hostname":"notebook.apps.hsulab.net","served":true},
			"linkedSignIn":{"id":"6a7d0b8e-6f6e-4b8a-9b63-0f0c2b8f6a14","slug":"jupyter-sso","name":"Jupyter sign-in"},
			"signInFor":null,"sso":null,"links":2,"accessRoles":1,"directoryRoles":0,"preferences":3,"icon":false,"warnings":`+p.warnings+`}`)
	case r.Method == http.MethodPost && r.URL.Path == appsPath+"/"+appID+"/delete":
		p.deleted = true
		_, _ = io.WriteString(w, `{"ok":true,"gatewayVersion":12,"removalPending":false}`)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"not_found"}`)
	}
}

func TestAppDeleteShowsTheImpactThenDeletes(t *testing.T) {
	defer i18n.Set(i18n.English)()
	portal := &fakeApps{warnings: "[]"}
	env := cmdtest.New(t, portal, nil)
	if err := env.Run(NewCmd, "delete", "route-notebook"); err == nil || err.Code != "usage" {
		t.Fatalf("without a terminal it must ask for --yes, got %v", err)
	}
	impact := env.ErrOut.String()
	for _, want := range []string{"its route notebook.apps.hsulab.net (stops working immediately)", "2 extra links", "3 personal preferences", `sign-in app "Jupyter sign-in"`} {
		if !strings.Contains(impact, want) {
			t.Errorf("impact lacks %q:\n%s", want, impact)
		}
	}
	if portal.deleted {
		t.Fatal("nothing may be deleted before confirming")
	}
	env.Factory.Output.Format = "table"
	if err := env.Run(NewCmd, "delete", "route-notebook", "--yes"); err != nil {
		t.Fatal(err)
	}
	if !portal.deleted || !strings.Contains(env.Out.String(), "removed in configuration") || !strings.Contains(env.Out.String(), "v12") {
		t.Fatalf("output:\n%s", env.Out)
	}
}

// First-party apps are deletable, after the warnings and typing the slug.
func TestAppDeleteOfAFirstPartyAppNeedsTheSlug(t *testing.T) {
	defer i18n.Set(i18n.English)()
	portal := &fakeApps{warnings: `["此應用由部署設定建立，重新部署後會再出現；要永久移除，請一併從部署設定刪除 OIDC_CLIENTS_JSON 的 x。"]`}
	t.Setenv("CI", "") // prompting is off under CI
	env := cmdtest.New(t, portal, nil)
	env.Factory.IOStreams.SetTTY(true)
	feed := iostreams.FeedStreams(env.Factory.IOStreams)
	defer feed.End()
	run := func() chan *clierr.Error {
		done := make(chan *clierr.Error, 1)
		go func() { done <- env.Run(NewCmd, "delete", "route-notebook") }()
		return done
	}
	done := run()
	if err := feed.Answer("Type route-notebook to confirm:", "wrong"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil || err.Code != "canceled" {
		t.Fatalf("a wrong slug cancels, got %v", err)
	}
	if !strings.Contains(env.ErrOut.String(), "重新部署後會再出現") || portal.deleted {
		t.Fatalf("warnings first, nothing deleted:\n%s", env.ErrOut)
	}
	done = run()
	if err := feed.Answer("Type route-notebook to confirm:", "route-notebook"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil || !portal.deleted {
		t.Fatalf("typing the slug deletes, got %v", err)
	}
}
