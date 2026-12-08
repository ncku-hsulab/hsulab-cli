package application

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

const aldineID = "4b1d2c3e-5f6a-4b7c-8d9e-0f1a2b3c4d5e"

// fakeSSOApp is a Portal holding one application that starts disabled, as new apps do.
type fakeSSOApp struct {
	mu        sync.Mutex
	appType   string
	enabled   bool
	saved     bool
	enableErr bool
	// createdWith is the last create body.
	createdWith map[string]any
}

func (p *fakeSSOApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	app := `"id":"` + aldineID + `","slug":"aldine","name":"Aldine","type":"` + p.appType + `","url":"https://aldine.apps.hsulab.net","category":"Tools","description":""`
	version := map[bool]string{false: "1", true: "2"}[p.saved]
	switch {
	case r.Method == http.MethodPost && r.URL.Path == appsPath:
		p.createdWith = map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&p.createdWith)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{`+app+`}`)
	case r.Method == http.MethodGet && r.URL.Path == appsPath:
		_, _ = io.WriteString(w, `[{`+app+`,"enabled":`+map[bool]string{false: "false", true: "true"}[p.enabled]+
			`,"listed":true,"roles":["member"],"directoryRoles":["member"],"sortOrder":0,"oidcClientId":"hsulab-aldine","managedBy":null,"owner":`+adminOwner+`,"mine":true,"iconId":null,"updatedAt":"2026-12-05T00:00:00Z"}]`)
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/app-routes":
		_, _ = io.WriteString(w, `{"routes":[]}`)
	case r.Method == http.MethodGet && r.URL.Path == appsPath+"/"+aldineID+"/sso":
		_, _ = io.WriteString(w, `{"source":"database","available":true,"issuer":"https://portal.hsulab.net","clientId":"hsulab-aldine","hasSecret":false,"version":`+version+`}`)
	case r.Method == http.MethodPut && r.URL.Path == appsPath+"/"+aldineID+"/sso":
		p.saved = true
		_, _ = io.WriteString(w, `{"source":"database","available":true,"issuer":"https://portal.hsulab.net","clientId":"hsulab-aldine","hasSecret":false,"version":2}`)
	case r.Method == http.MethodPost && r.URL.Path == appsPath+"/"+aldineID+"/enable":
		if p.enableErr {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"sso_credentials_revoked"}`)
			return
		}
		p.enabled = true
		_, _ = io.WriteString(w, `{"ok":true}`)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"not_found"}`)
	}
}

func TestAppCreateSaysItIsDisabledAndWhatToDoNext(t *testing.T) {
	defer i18n.Set(i18n.English)()
	base := []string{"create", "--slug", "aldine", "--name", "Aldine", "--category", "Tools", "--url", "https://aldine.apps.hsulab.net", "--role", "member"}
	cases := []struct {
		name, appType string
		args          []string
		next          string
	}{
		{"oidc", "OIDC", []string{"--kind", "sso", "--protocol", "oidc"}, "hsulab app sso set-oidc aldine --redirect-uri <url> --enable"},
		{"saml", "SAML", []string{"--kind", "sso", "--protocol", "saml"}, "hsulab app sso set-saml aldine --metadata @sp-metadata.xml --enable"},
		// Settings given at creation: only enabling is left.
		{"oidc with settings", "OIDC", []string{"--kind", "sso", "--protocol", "oidc", "--redirect-uri", "https://aldine.apps.hsulab.net/cb"}, "hsulab app enable aldine"},
		{"bookmark", "BOOKMARK", []string{"--kind", "bookmark"}, "hsulab app enable aldine"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			portal := &fakeSSOApp{appType: c.appType}
			env := cmdtest.New(t, portal, nil)
			args := append(append([]string{}, base...), c.args...)
			env.Factory.Output.Format = "table"
			if err := env.Run(NewCmd, args...); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"disabled: nobody can use it or sign in yet", c.next} {
				if !strings.Contains(env.Out.String(), want) {
					t.Errorf("output lacks %q:\n%s", want, env.Out)
				}
			}
			env.Factory.Output.Format = "json"
			if err := env.Run(NewCmd, args...); err != nil {
				t.Fatal(err)
			}
			var got struct {
				Application struct {
					Slug string `json:"slug"`
				} `json:"application"`
				Enabled *bool  `json:"enabled"`
				Next    string `json:"next"`
			}
			if err := json.Unmarshal(env.Out.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.Application.Slug != "aldine" || got.Enabled == nil || *got.Enabled || got.Next != c.next {
				t.Fatalf("json: %s", env.Out)
			}
		})
	}
}

func TestAppCreateEnabledHasNoNextStep(t *testing.T) {
	portal := &fakeSSOApp{appType: "BOOKMARK", enabled: true}
	env := cmdtest.New(t, portal, nil)
	if err := env.Run(NewCmd, "create", "--kind", "bookmark", "--slug", "aldine", "--name", "Aldine", "--category", "Tools", "--url", "https://aldine.apps.hsulab.net", "--role", "member"); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(env.Out.Bytes(), &got); err != nil || got["enabled"] != true || got["next"] != "" {
		t.Fatalf("json: %s", env.Out)
	}
}

func TestSetOIDCRemindsWhileTheAppIsDisabled(t *testing.T) {
	defer i18n.Set(i18n.English)()
	portal := &fakeSSOApp{appType: "OIDC"}
	env := cmdtest.New(t, portal, nil)
	env.Factory.Output.Format = "table"
	if err := env.Run(NewCmd, "sso", "set-oidc", "aldine", "--redirect-uri", "https://aldine.apps.hsulab.net/oauth/callback"); err != nil {
		t.Fatal(err)
	}
	if portal.enabled {
		t.Fatal("without --enable the app must stay disabled")
	}
	for _, want := range []string{"Saved", "disabled: nobody can use it or sign in yet", "hsulab app enable aldine"} {
		if !strings.Contains(env.Out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, env.Out)
		}
	}
}

func TestSetOIDCEnableSavesThenEnables(t *testing.T) {
	portal := &fakeSSOApp{appType: "OIDC"}
	env := cmdtest.New(t, portal, nil)
	if err := env.Run(NewCmd, "sso", "set-oidc", "aldine", "--redirect-uri", "https://aldine.apps.hsulab.net/oauth/callback", "--enable"); err != nil {
		t.Fatal(err)
	}
	if !portal.saved || !portal.enabled {
		t.Fatalf("saved=%v enabled=%v", portal.saved, portal.enabled)
	}
	var got map[string]any
	if err := json.Unmarshal(env.Out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["enabled"] != true || got["next"] != nil || got["clientId"] != "hsulab-aldine" {
		t.Fatalf("json: %s", env.Out)
	}
}

func TestSetSAMLEnableFailureSaysTheSettingsWereSaved(t *testing.T) {
	for _, lang := range []struct {
		set  i18n.Lang
		want string
	}{{i18n.English, "Settings saved, but enabling failed"}, {i18n.Chinese, "設定已儲存"}} {
		restore := i18n.Set(lang.set)
		portal := &fakeSSOApp{appType: "SAML", enableErr: true}
		env := cmdtest.New(t, portal, nil)
		err := env.Run(NewCmd, "sso", "set-saml", "aldine", "--metadata", "<EntityDescriptor/>", "--enable")
		restore()
		if err == nil || err.Code != "sso_credentials_revoked" || !strings.HasPrefix(err.Message, lang.want) || err.Hint != "hsulab app enable aldine" {
			t.Fatalf("got %#v", err)
		}
		if !portal.saved || portal.enabled {
			t.Fatalf("saved=%v enabled=%v", portal.saved, portal.enabled)
		}
	}
}

func TestSetOIDCOnAnEnabledAppAddsNoReminder(t *testing.T) {
	defer i18n.Set(i18n.English)()
	portal := &fakeSSOApp{appType: "OIDC", enabled: true}
	env := cmdtest.New(t, portal, nil)
	env.Factory.Output.Format = "table"
	if err := env.Run(NewCmd, "sso", "set-oidc", "aldine", "--redirect-uri", "https://aldine.apps.hsulab.net/oauth/callback", "--enable"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(env.Out.String(), "Next") || !strings.Contains(env.Out.String(), "enabled") {
		t.Fatalf("output:\n%s", env.Out)
	}
}
