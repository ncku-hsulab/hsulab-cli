package daemoncmd

import "testing"

// A daemon enrolled without a stored Portal origin fetches Portal's keys from production.
func TestPortalOriginOfDefaultsToProduction(t *testing.T) {
	if got := portalOriginOf(""); got != "https://portal.hsulab.net" {
		t.Fatalf("empty origin = %q", got)
	}
	if got := portalOriginOf("https://portal.example.test"); got != "https://portal.example.test" {
		t.Fatalf("configured origin = %q", got)
	}
}
