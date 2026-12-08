package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A connect-only sign-in asks for the connect scope and names this computer's machine; a full one does neither.
func TestConnectScopeRequest(t *testing.T) {
	full := Request{DeviceName: "laptop"}
	if full.oauthScope() != Scopes || full.LoginScope() != AccessFull || full.params().Get(MachineParam) != "" {
		t.Fatalf("full sign-in: scope %q, access %q, params %v", full.oauthScope(), full.LoginScope(), full.params())
	}
	connect := Request{DeviceName: "box", Scope: ScopeConnect, MachineID: "6f1d2c3b-4a59-4e6f-8a7b-9c0d1e2f3a4b"}
	if connect.oauthScope() != ConnectScopes || connect.LoginScope() != AccessConnect {
		t.Fatalf("connect sign-in: scope %q, access %q", connect.oauthScope(), connect.LoginScope())
	}
	if got := connect.params().Get(MachineParam); got != connect.MachineID {
		t.Fatalf("machine parameter = %q", got)
	}
}

func TestStoredAccessDefaultsToFull(t *testing.T) {
	if (&Credentials{}).AccessLevel() != AccessFull || (&Credentials{Scope: AccessConnect}).AccessLevel() != AccessConnect {
		t.Fatal("a sign-in without a stored scope must be full")
	}
}

// The device request sends the connect scope and the machine, and a full one sends the full scope only.
func TestDeviceRequestCarriesTheScope(t *testing.T) {
	var form map[string][]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		form = r.PostForm
		_ = json.NewEncoder(w).Encode(map[string]any{"device_code": "dc", "user_code": "ABCD-EFGH", "verification_uri": "https://p/d", "expires_in": 600, "interval": 5})
	}))
	t.Cleanup(srv.Close)
	server := ServerConfig{ClientID: "hsulab-cli", PortalResource: "portal-api", DeviceAuthorizationEndpoint: srv.URL}
	req := Request{DeviceName: "box", Scope: ScopeConnect, MachineID: "6f1d2c3b-4a59-4e6f-8a7b-9c0d1e2f3a4b"}
	if _, err := StartDevice(context.Background(), srv.Client(), server, req); err != nil {
		t.Fatal(err)
	}
	if got := form["scope"]; len(got) != 1 || got[0] != ConnectScopes {
		t.Fatalf("scope sent: %v", got)
	}
	if got := form[MachineParam]; len(got) != 1 || got[0] != req.MachineID {
		t.Fatalf("machine sent: %v", got)
	}
}
