package sshcmd

import (
	"encoding/json"
	"testing"
)

// MachineDetail's sshLogin replaces the owner-in-account-map guess, and sshd is read as reported.
func TestApplyExtrasReadsSSHLoginAndSshd(t *testing.T) {
	read := func(body string) Machine {
		t.Helper()
		var extra machineExtras
		if err := json.Unmarshal([]byte(body), &extra); err != nil {
			t.Fatal(err)
		}
		var m Machine
		m.applyExtras(true, extra)
		return m
	}
	// An older Connect: no sshLogin, the owner is not in the account map.
	old := read(`{"ownerUserId":"u1","policy":{"ssh":{"enabled":true,"portalCert":true,"accountMap":[]}}}`)
	if !old.NoPrincipals || old.Login != nil || old.Sshd != nil {
		t.Fatalf("old Connect: %+v", old)
	}
	m := read(`{"ownerUserId":"u1","policy":{"ssh":{"enabled":true,"portalCert":true,"accountMap":[]}},
		"sshLogin":{"accounts":["alice"],"sameNameDefault":true},
		"sshd":{"listening":false,"hostKeys":true,"accounts":[{"username":"alice","exists":false,"system":false}],"reportedAt":"2026-12-06T10:00:00Z"}}`)
	if m.NoPrincipals || m.Login == nil || !m.Login.SameNameDefault || m.Sshd == nil || m.Sshd.Listening || !m.Sshd.HostKeys {
		t.Fatalf("new Connect: %+v", m)
	}
	if a, ok := m.Sshd.account("alice"); !ok || a.Exists {
		t.Fatalf("alice = %+v %v", a, ok)
	}
	none := read(`{"sshLogin":{"accounts":[],"sameNameDefault":false},"sshd":null}`)
	if !none.NoPrincipals || none.Sshd != nil {
		t.Fatalf("no accounts: %+v", none)
	}
}
