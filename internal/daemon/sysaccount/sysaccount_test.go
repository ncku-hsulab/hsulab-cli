package sysaccount

import (
	"errors"
	"os/user"
	"testing"
)

func TestClassify(t *testing.T) {
	users := map[string]string{"root": "0", "alice": "1001", "mac": "501", "svc": "998"}
	lookup := func(name string) (*user.User, error) {
		if name == "broken" {
			return nil, errors.New("nss down")
		}
		uid, ok := users[name]
		if !ok {
			return nil, user.UnknownUserError(name)
		}
		return &user.User{Username: name, Uid: uid}, nil
	}
	cases := []struct {
		goos, name string
		want       Presence
	}{
		{"linux", "root", Presence{Exists: true, System: true}},
		{"linux", "alice", Presence{Exists: true}},
		{"linux", "svc", Presence{Exists: true, System: true}},
		{"linux", "mac", Presence{Exists: true, System: true}},
		{"darwin", "mac", Presence{Exists: true}},
		{"darwin", "_www", Presence{System: true}},
		{"linux", "nobody-here", Presence{}},
		{"linux", "broken", Presence{System: true}},
	}
	for _, c := range cases {
		if got := classify(c.goos, c.name, lookup); got != c.want {
			t.Errorf("%s %s: got %+v, want %+v", c.goos, c.name, got, c.want)
		}
	}
}
