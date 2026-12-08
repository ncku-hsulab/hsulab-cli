package sshcmd

import (
	"encoding/json"
	"slices"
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

// A lab administrator can SSH with the admin login Connect offers (PROTOCOL.md 12.7), whether or not the listed
// permissions show SSH. Connect names grantId "admin" for every administrator, so an administrator of a personal
// machine they do not own, and a member of a lab machine, must not count as able to SSH.
func TestApplyExtrasCanSSHForLabAdministrator(t *testing.T) {
	read := func(mine bool, body string) Machine {
		t.Helper()
		var extra machineExtras
		if err := json.Unmarshal([]byte(body), &extra); err != nil {
			t.Fatal(err)
		}
		var m Machine
		m.applyExtras(mine, extra)
		return m
	}
	const policyOn = `"policy":{"ssh":{"enabled":true,"portalCert":true,"accountMap":[]}}`

	// Connect without SSH in the listed permissions, and with it.
	lab := read(false, `{"grantId":"admin","permissions":[],`+policyOn+`,"sshLogin":{"accounts":["root"],"sameNameDefault":false}}`)
	if !lab.CanSSH || lab.GrantID != "admin" || lab.Login == nil || !slices.Equal(lab.Login.Accounts, []string{"root"}) {
		t.Fatalf("lab administrator: %+v", lab)
	}
	if listed := read(false, `{"grantId":"admin","permissions":["SSH"],`+policyOn+`,"sshLogin":{"accounts":["root"]}}`); !listed.CanSSH {
		t.Fatalf("lab administrator with listed SSH: %+v", listed)
	}

	// Administrator of a personal machine they do not own: grantId "admin", but no sshLogin.
	if personal := read(false, `{"grantId":"admin","permissions":[],`+policyOn+`,"sshLogin":null}`); personal.CanSSH {
		t.Fatalf("administrator of a personal machine: %+v", personal)
	}
	// A member of a lab machine: no grant, no admin login.
	if member := read(false, `{"grantId":null,"permissions":[],`+policyOn+`,"sshLogin":null}`); member.CanSSH {
		t.Fatalf("member of a lab machine: %+v", member)
	}
	// The owner keeps access.
	if owner := read(true, `{"grantId":"owner","permissions":[],`+policyOn+`,"sshLogin":null}`); !owner.CanSSH {
		t.Fatalf("owner: %+v", owner)
	}
}
