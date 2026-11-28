// Package build exposes version information injected at link time by GoReleaser.
package build

import "runtime/debug"

// These are overridden with -ldflags "-X" in release builds.
var (
	Version = "dev"
	Commit  = ""
	Date    = ""
)

// Repository is the GitHub repository that publishes official releases.
const Repository = "ncku-hsulab/hsulab-cli"

func init() {
	if Version != "dev" {
		return
	}
	// `go install` builds carry module version and VCS data instead of ldflags.
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	if v := info.Main.Version; v != "" && v != "(devel)" {
		Version = v
	}
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			if Commit == "" {
				Commit = setting.Value
			}
		case "vcs.time":
			if Date == "" {
				Date = setting.Value
			}
		}
	}
}

// IsRelease reports whether this binary came from a tagged release build.
func IsRelease() bool {
	return Version != "dev" && len(Version) > 1 && Version[0] == 'v'
}
