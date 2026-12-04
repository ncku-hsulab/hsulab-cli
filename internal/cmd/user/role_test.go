package user

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

const (
	teamID = "7b0e2c1d-3a4b-4c5d-8e6f-7a8b9c0d1e2f"
	adaID  = "1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
)

// fakeRoles serves the role and user endpoints the role commands use and records writes.
type fakeRoles struct {
	mu    sync.Mutex
	calls []string
}

func (p *fakeRoles) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	if r.Method != http.MethodGet {
		p.calls = append(p.calls, r.Method+" "+r.URL.Path+" "+string(body))
	}
	w.Header().Set("Content-Type", "application/json")
	user := `{"id":"` + adaID + `","username":"ada","name":"Ada","email":"ada@example.edu","status":"ACTIVE","roles":["member"],"createdAt":"2026-12-01T00:00:00Z"}`
	switch {
	case r.Method == http.MethodGet && r.URL.Path == rolesPath:
		_, _ = io.WriteString(w, `{"roles":[{"id":"`+teamID+`","key":"team:0a1b2c3d","name":"影像組","team":true,"members":1,"apps":1},
		 {"id":"00000000-0000-4000-8000-000000000001","key":"admin","name":"管理員","team":false,"members":2,"apps":0}]}`)
	case r.Method == http.MethodGet && r.URL.Path == rolesPath+"/"+teamID:
		_, _ = io.WriteString(w, `{"id":"`+teamID+`","key":"team:0a1b2c3d","name":"影像組","team":true,"members":1,"apps":1,
		 "people":[{"id":"`+adaID+`","name":"Ada","username":"ada","status":"ACTIVE"}],"ownedApps":[{"id":"`+teamID+`","name":"Grafana"}]}`)
	case r.Method == http.MethodGet && r.URL.Path == rolesPath+"/"+teamID+"/deletion":
		_, _ = io.WriteString(w, `{"name":"影像組","members":1,"ownedApps":[{"id":"`+teamID+`","name":"Grafana"}],"accessApps":[],"directoryApps":[],"mailboxes":[],"links":[]}`)
	case r.Method == http.MethodGet && r.URL.Path == usersPath:
		_, _ = io.WriteString(w, `{"items":[`+user+`],"nextCursor":null}`)
	case r.Method == http.MethodGet && r.URL.Path == usersPath+"/"+adaID:
		_, _ = io.WriteString(w, user)
	case r.Method == http.MethodPost && r.URL.Path == rolesPath:
		var in map[string]string
		_ = json.Unmarshal(body, &in)
		if in["name"] == "影像組" {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"name_taken"}`)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"`+teamID+`","key":"team:ffff0000","name":"`+in["name"]+`","team":true,"members":0,"apps":0}`)
	case r.URL.Path == rolesPath+"/00000000-0000-4000-8000-000000000001":
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"error":"system_role"}`)
	default:
		_, _ = io.WriteString(w, `{"ok":true}`)
	}
}

func (p *fakeRoles) writes() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.calls...)
}

func TestRoleCommands(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := &fakeRoles{}
	env := cmdtest.New(t, p, nil)
	if err := env.Run(NewRoleCmd, "list"); err != nil || !strings.Contains(env.Out.String(), "team:0a1b2c3d") {
		t.Fatalf("list: %v %s", err, env.Out)
	}
	if err := env.Run(NewRoleCmd, "create", "影像組"); err == nil || err.Code != "name_taken" || err.Hint == "" {
		t.Fatalf("a taken name must explain itself: %+v", err)
	}
	if err := env.Run(NewRoleCmd, "create", "訊號組"); err != nil {
		t.Fatal(err)
	}
	if err := env.Run(NewRoleCmd, "rename", "team:0a1b2c3d", "影像處理組"); err != nil {
		t.Fatal(err)
	}
	if err := env.Run(NewRoleCmd, "rename", "admin", "x"); err == nil || err.Code != "system_role" || !strings.Contains(err.Hint, "hsulab user update") {
		t.Fatalf("system role: %+v", err)
	}
	if err := env.Run(NewRoleCmd, "members", "add", "影像組", "ada"); err != nil {
		t.Fatal(err)
	}
	if err := env.Run(NewRoleCmd, "members", "remove", "影像組", "ada"); err == nil || err.Exit != clierr.ExitUsage || !strings.Contains(err.Message, "Grafana") {
		t.Fatalf("removing a member asks first and names the apps they stop managing: %+v", err)
	}
	if err := env.Run(NewRoleCmd, "members", "remove", "影像組", "ada", "--yes"); err != nil {
		t.Fatal(err)
	}
	if err := env.Run(NewRoleCmd, "members", "add", "影像組", "nobody"); err == nil || err.Exit != clierr.ExitNotFound {
		t.Fatalf("unknown person: %+v", err)
	}
	if err := env.Run(NewRoleCmd, "delete", "影像組"); err == nil || err.Exit != clierr.ExitUsage {
		t.Fatalf("delete asks first: %+v", err)
	}
	if err := env.Run(NewRoleCmd, "delete", "影像組", "--yes"); err != nil {
		t.Fatal(err)
	}
	if err := env.Run(NewRoleCmd, "get", "nope"); err == nil || err.Exit != clierr.ExitNotFound {
		t.Fatalf("unknown role: %+v", err)
	}
	want := []string{
		"POST " + rolesPath + ` {"name":"影像組"}`,
		"POST " + rolesPath + ` {"name":"訊號組"}`,
		"PATCH " + rolesPath + "/" + teamID + ` {"name":"影像處理組"}`,
		"PATCH " + rolesPath + "/00000000-0000-4000-8000-000000000001" + ` {"name":"x"}`,
		"POST " + rolesPath + "/" + teamID + `/members {"userId":"` + adaID + `"}`,
		"DELETE " + rolesPath + "/" + teamID + "/members/" + adaID + " ",
		"POST " + rolesPath + "/" + teamID + "/delete ",
	}
	got := p.writes()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("writes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
