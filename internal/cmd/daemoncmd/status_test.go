package daemoncmd

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

// statusRows renders the roster and refresh rows in zh-Hant at now, as `hsulab daemon status` shows them.
func statusRows(t *testing.T, st localapi.Status, now time.Time) map[string]string {
	t.Helper()
	restore := i18n.Set(i18n.Chinese)
	defer restore()
	rows := map[string]string{}
	for _, r := range statusFields(st, now) {
		rows[r[0]] = r[1]
	}
	return rows
}

var statusNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func TestStatusShowsRosterVersionAndRecentRefresh(t *testing.T) {
	st := localapi.Status{
		RosterState:          directory.RosterVerified,
		RosterVersion:        3,
		DirectoryRefreshedAt: statusNow.Add(-2 * time.Minute).Format(time.RFC3339),
	}
	rows := statusRows(t, st, statusNow)
	if got := rows["名單版本"]; got != "第 3 版" {
		t.Fatalf("名單版本 = %q, want 第 3 版", got)
	}
	if got := rows["最後更新"]; got != "2 分鐘前" {
		t.Fatalf("最後更新 = %q, want 2 分鐘前 with no warning", got)
	}
}

func TestStatusNamesLegacyAndInvalidRosters(t *testing.T) {
	legacy := statusRows(t, localapi.Status{RosterState: directory.RosterLegacy}, statusNow)
	if got := legacy["名單版本"]; got != "尚未啟用" {
		t.Fatalf("legacy 名單版本 = %q, want 尚未啟用", got)
	}
	invalid := statusRows(t, localapi.Status{RosterState: directory.RosterInvalid}, statusNow)
	if got := invalid["名單版本"]; got != "無法驗證" {
		t.Fatalf("invalid 名單版本 = %q, want 無法驗證", got)
	}
}

// Copies that disagree are named as a conflict, not as an unverified roster, so the operator knows to look at the fork.
func TestStatusNamesRosterConflict(t *testing.T) {
	conflict := statusRows(t, localapi.Status{RosterState: directory.RosterConflict, RosterVersion: 3}, statusNow)
	if got := conflict["名單版本"]; got != "名單有衝突" {
		t.Fatalf("conflict 名單版本 = %q, want 名單有衝突", got)
	}
}

// Older than ten minutes the refresh reads as stale; exactly ten minutes is still fresh.
func TestStatusMarksStaleDirectory(t *testing.T) {
	stale := statusRows(t, localapi.Status{
		RosterState:          directory.RosterLegacy,
		DirectoryRefreshedAt: statusNow.Add(-11 * time.Minute).Format(time.RFC3339),
	}, statusNow)
	if got := stale["最後更新"]; got != "11 分鐘前（警告：超過 10 分鐘未更新）" {
		t.Fatalf("stale 最後更新 = %q", got)
	}

	edge := statusRows(t, localapi.Status{
		RosterState:          directory.RosterLegacy,
		DirectoryRefreshedAt: statusNow.Add(-10 * time.Minute).Format(time.RFC3339),
	}, statusNow)
	if got := edge["最後更新"]; strings.Contains(got, "警告") {
		t.Fatalf("exactly ten minutes marked stale: %q", got)
	}
}

func TestStatusRelativeUnitsAndNeverRefreshed(t *testing.T) {
	cases := map[time.Duration]string{
		0:                "剛剛",
		-5 * time.Second: "剛剛",
		45 * time.Second: "剛剛",
		3 * time.Hour:    "3 小時前（警告：超過 10 分鐘未更新）",
		50 * time.Hour:   "2 天前（警告：超過 10 分鐘未更新）",
	}
	for age, want := range cases {
		got := statusRows(t, localapi.Status{RosterState: directory.RosterLegacy, DirectoryRefreshedAt: statusNow.Add(-age).Format(time.RFC3339)}, statusNow)["最後更新"]
		if got != want {
			t.Fatalf("age %v: 最後更新 = %q, want %q", age, got, want)
		}
	}
	if got := statusRows(t, localapi.Status{RosterState: directory.RosterLegacy}, statusNow)["最後更新"]; got != "尚未收到" {
		t.Fatalf("never refreshed: 最後更新 = %q, want 尚未收到", got)
	}
}

// The machine-readable status carries the roster and refresh fields under their JSON names.
func TestStatusJSONIncludesRosterFields(t *testing.T) {
	data, err := json.Marshal(localapi.Status{RosterVersion: 3, RosterState: directory.RosterVerified, DirectoryRefreshedAt: "2026-12-09T12:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got["rosterVersion"] != float64(3) || got["rosterState"] != "verified" || got["directoryRefreshedAt"] != "2026-12-09T12:00:00Z" {
		t.Fatalf("status JSON %s lacks the roster fields", data)
	}
}
