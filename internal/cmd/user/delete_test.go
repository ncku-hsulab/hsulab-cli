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
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

const (
	deleteUserID = "3f0c9a2e-1b2c-4d3e-8f40-5a6b7c8d9e0f"
	notebookID   = "9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d"
	grafanaID    = "1d2e3f40-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
)

// fakeDelete serves the account and deletion endpoints. Deleting answers deleteStatus and
// deleteCode when deleteCode is set; otherwise it succeeds.
type fakeDelete struct {
	mu           sync.Mutex
	deletes      []string
	self         bool
	deleteStatus int
	deleteCode   string
}

func (p *fakeDelete) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	w.Header().Set("Content-Type", "application/json")
	user := `{"id":"` + deleteUserID + `","username":"ada","displayName":"Ada Chen","email":"ada@example.edu","status":"ACTIVE","roles":["member"],"createdAt":"2026-12-01T00:00:00Z"}`
	switch {
	case r.Method == http.MethodGet && r.URL.Path == usersPath:
		_, _ = io.WriteString(w, `{"items":[`+user+`],"nextCursor":null}`)
	case r.Method == http.MethodGet && r.URL.Path == usersPath+"/"+deleteUserID:
		_, _ = io.WriteString(w, user)
	case r.Method == http.MethodGet && r.URL.Path == usersPath+"/"+deleteUserID+"/deletion":
		_, _ = io.WriteString(w, previewJSON(p.self))
	case r.Method == http.MethodPost && r.URL.Path == usersPath+"/"+deleteUserID+"/delete":
		p.deletes = append(p.deletes, string(body))
		if p.deleteCode != "" {
			w.WriteHeader(p.deleteStatus)
			_, _ = io.WriteString(w, `{"error":"`+p.deleteCode+`"}`)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true,"nasQueued":true,"appsHandedOver":1,"mailboxesHandedOver":1}`)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"not_found"}`)
	}
}

func (p *fakeDelete) deleted() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.deletes...)
}

// previewJSON is what GET …/deletion answers for ada: a route she owns (handed to the
// administrators with its address unchanged), an app that is not a route, a shared mailbox, a
// Portal-managed NAS account, GitHub sign-in and two extra items to show.
func previewJSON(self bool) string {
	selfText := "false"
	if self {
		selfText = "true"
	}
	return `{"user":{"id":"` + deleteUserID + `","username":"ada","displayName":"Ada Chen","kind":"PERSON"},
	 "self":` + selfText + `,"sessions":2,"passkeys":1,"apiTokens":0,"accessTokens":1,"automationKeys":0,"pushDevices":3,
	 "roles":["member","website:editor"],"signInLinks":["GITHUB"],
	 "apps":[{"id":"` + notebookID + `","slug":"notebook","name":"Notebook","hostname":"notebook.apps.hsulab.net","memberZone":true},
	   {"id":"` + grafanaID + `","slug":"grafana","name":"Grafana","hostname":null,"memberZone":false}],
	 "mailboxes":[{"id":"` + grafanaID + `","address":"ada@apps.hsulab.net","label":"Ada"}],
	 "sharedMailboxes":1,"nas":{"username":"ada"},"machines":2,"announcements":1}`
}

func TestUserDeleteDryRunShowsTheThreeGroups(t *testing.T) {
	defer i18n.Set(i18n.Chinese)()
	p := &fakeDelete{}
	env := cmdtest.New(t, p, nil)
	env.Factory.Output.Format = "table"
	if err := env.Run(NewCmd, "delete", "ada", "--dry-run"); err != nil {
		t.Fatal(err)
	}
	out := env.Out.String()
	for _, want := range []string{
		"一起刪除", "會一起更新", "保留",
		"2 個登入立即結束", "1 個 Passkey", "角色：member、website:editor",
		"GitHub", "NAS 帳號 ada", "1 個共用信箱的存取", "通知、設定與 3 台裝置的推播", "HsuLab Connect 存取",
		"notebook.apps.hsulab.net：網址不變，改由管理員負責", "「Grafana」改由管理員負責", "信箱 ada@apps.hsulab.net 交給管理員",
		"2 台 Connect 機器改由管理員附加路由", "1 則公告，不再顯示作者", "稽核紀錄",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("preview lacks %q:\n%s", want, out)
		}
	}
	if len(p.deleted()) != 0 {
		t.Fatal("a dry run deletes nothing")
	}
}

func TestUserDeleteDryRunJSONIsThePreview(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := &fakeDelete{}
	env := cmdtest.New(t, p, nil)
	if err := env.Run(NewCmd, "delete", "ada", "--dry-run"); err != nil {
		t.Fatal(err)
	}
	var got struct {
		User     struct{ Username string } `json:"user"`
		Sessions int                       `json:"sessions"`
		Apps     []struct {
			Name string `json:"name"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(env.Out.Bytes(), &got); err != nil {
		t.Fatalf("json: %v\n%s", err, env.Out)
	}
	if got.User.Username != "ada" || got.Sessions != 2 || len(got.Apps) != 2 {
		t.Fatalf("preview JSON: %+v", got)
	}
	if len(p.deleted()) != 0 {
		t.Fatal("a dry run deletes nothing")
	}
}

func TestUserDeleteWithoutATerminalNeedsYes(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := &fakeDelete{}
	env := cmdtest.New(t, p, nil)
	err := env.Run(NewCmd, "delete", "ada")
	if err == nil || err.Exit != clierr.ExitUsage || !strings.Contains(err.Message, "--yes") {
		t.Fatalf("without a terminal the question can't be answered: %+v", err)
	}
	if !strings.Contains(env.ErrOut.String(), "Deleted with the account") {
		t.Fatalf("the preview is shown before the question:\n%s", env.ErrOut)
	}
	if len(p.deleted()) != 0 {
		t.Fatal("nothing deleted without an answer")
	}
}

func TestUserDeleteTypedUsernameConfirms(t *testing.T) {
	defer i18n.Set(i18n.Chinese)()
	t.Setenv("CI", "")
	p := &fakeDelete{}
	env := cmdtest.New(t, p, nil)
	env.Factory.IOStreams.SetTTY(true)
	feed := iostreams.FeedStreams(env.Factory.IOStreams)
	defer feed.End()
	run := func() chan *clierr.Error {
		done := make(chan *clierr.Error, 1)
		go func() { done <- env.Run(NewCmd, "delete", "ada") }()
		return done
	}

	done := run()
	if err := feed.Answer("以確認刪除", "yes"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil || err.Code != "canceled" {
		t.Fatalf("a mismatch aborts, got %+v", err)
	}
	if len(p.deleted()) != 0 || !strings.Contains(env.ErrOut.String(), "沒有刪除任何東西") {
		t.Fatalf("a mismatch deletes nothing and says so:\n%s", env.ErrOut)
	}

	done = run()
	if err := feed.Answer("以確認刪除", "ada"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("typing the username deletes, got %+v", err)
	}
	if got := p.deleted(); len(got) != 1 || got[0] != "{}" {
		t.Fatalf("delete body: %q", got)
	}
}

func TestUserDeleteYesSkipsTheQuestion(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := &fakeDelete{}
	env := cmdtest.New(t, p, nil)
	if err := env.Run(NewCmd, "delete", "ada", "--yes"); err != nil {
		t.Fatal(err)
	}
	if len(p.deleted()) != 1 {
		t.Fatalf("expected one delete, got %q", p.deleted())
	}
	out := env.Out.String()
	for _, want := range []string{`"username": "ada"`, `"nasQueued": true`, `"appsHandedOver": 1`, `"mailboxesHandedOver": 1`} {
		if !strings.Contains(out, want) {
			t.Errorf("result lacks %s:\n%s", want, out)
		}
	}
}

func TestUserDeleteMapsThePortalsRefusals(t *testing.T) {
	defer i18n.Set(i18n.Chinese)()
	cases := []struct {
		name   string
		status int
		code   string
		exit   clierr.ExitCode
		want   string
	}{
		{"recent login", http.StatusForbidden, "recent_login_required", clierr.ExitForbidden, "Passkey"},
		{"not an admin", http.StatusForbidden, "forbidden", clierr.ExitForbidden, "管理員"},
		{"not found", http.StatusNotFound, "not_found", clierr.ExitNotFound, "不存在"},
		{"own account", http.StatusConflict, "cannot_delete_self", clierr.ExitForbidden, "自己的帳號"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := &fakeDelete{deleteStatus: c.status, deleteCode: c.code}
			env := cmdtest.New(t, p, nil)
			err := env.Run(NewCmd, "delete", "ada", "--yes")
			if err == nil || err.Code != c.code || err.Exit != c.exit || !strings.Contains(err.Message, c.want) {
				t.Fatalf("got %+v, want code %s with %q", err, c.code, c.want)
			}
		})
	}
}

func TestUserDeleteRecentLoginPointsToThePortal(t *testing.T) {
	defer i18n.Set(i18n.Chinese)()
	p := &fakeDelete{deleteStatus: http.StatusForbidden, deleteCode: "recent_login_required"}
	env := cmdtest.New(t, p, nil)
	err := env.Run(NewCmd, "delete", "ada", "--yes")
	if err == nil {
		t.Fatal("a bearer token can't delete")
	}
	if !strings.Contains(err.Message, "命令列無法刪除成員") {
		t.Fatalf("message: %q", err.Message)
	}
	if !strings.Contains(err.Hint, "成員 → 總覽 → 刪除成員") || !strings.Contains(err.Hint, "http://127.0.0.1") || !strings.Contains(err.Hint, "/admin/users") {
		t.Fatalf("hint must name the web path and print its URL: %q", err.Hint)
	}
}

func TestUserDeleteUnauthorizedMapping(t *testing.T) {
	defer i18n.Set(i18n.Chinese)()
	err := explainDeleteError(&clierr.Error{Exit: clierr.ExitAuth, Code: "unauthorized", Message: "x"}, "https://portal.example")
	e := clierr.AsError(err)
	if e.Exit != clierr.ExitAuth || e.Message != "登入已結束。" || !strings.Contains(e.Hint, "hsulab auth login") {
		t.Fatalf("unauthorized: %+v", e)
	}
}
