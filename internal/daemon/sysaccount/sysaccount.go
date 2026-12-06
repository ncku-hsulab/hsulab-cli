// Package sysaccount looks up local accounts for the SSH same-name default: whether a name exists and
// whether it is a system account, which the default never maps (PROTOCOL.md 12.5).
package sysaccount

import (
	"errors"
	"os/user"
	"runtime"
	"strconv"
	"strings"
)

// Presence is what the daemon knows about one account name.
type Presence struct {
	Exists bool
	System bool
}

// Lookup reports whether name is a local account and whether it is a system account: uid below 1000
// on Linux, below 500 or a leading "_" on macOS, and root everywhere. A name that does not exist is
// not a system account. A lookup error other than "unknown user" counts as a system account, so the
// default fails closed.
func Lookup(name string) Presence {
	return classify(runtime.GOOS, name, user.Lookup)
}

// IsSystem is Lookup(name).System, for callers that only filter.
func IsSystem(name string) bool { return Lookup(name).System }

func classify(goos, name string, lookup func(string) (*user.User, error)) Presence {
	if goos == "darwin" && strings.HasPrefix(name, "_") {
		return Presence{System: true}
	}
	u, err := lookup(name)
	if err != nil {
		var unknown user.UnknownUserError
		if errors.As(err, &unknown) {
			return Presence{}
		}
		return Presence{System: true}
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return Presence{Exists: true, System: true}
	}
	limit := 1000
	if goos == "darwin" {
		limit = 500
	}
	return Presence{Exists: true, System: uid < limit}
}
