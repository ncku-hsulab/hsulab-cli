#!/bin/sh
# The one CI entry point (`mise run ci`). PRs run it on Linux and Windows; main and releases also run it on macOS;
# run it locally before every push. Static checks (format, lint, cross-platform vet, generated-file drift, install
# scripts) and the container tests (tools/realsshd.sh, tools/daemonsmoke.sh) run on Linux and macOS hosts; every
# host runs the race tests.
set -eu

host=$(go env GOHOSTOS)

step() { printf '\n== %s\n' "$*"; }

# drift fails when regenerating changes the working tree: it compares the tree before and after, so it works on a tree
# with uncommitted edits too.
tree() { { git diff; git status --porcelain --untracked-files=all; } | git hash-object --stdin; }

if [ "$host" != windows ]; then
	step "format"
	golangci-lint fmt --diff ./...

	for goos in linux darwin windows; do
		step "vet, test build and lint for GOOS=$goos"
		# go vet type-checks every package with its tests, so a test that does not build on $goos fails here.
		GOOS=$goos go vet ./...
		GOOS=$goos go vet -tags connect2 ./internal/daemon/... ./internal/cmd/daemoncmd ./internal/cmd/connectcmd ./internal/cmd/machinecmd ./internal/cmd/sshcmd
		GOOS=$goos golangci-lint run ./...
	done

	# What the release builds (.goreleaser.yaml: CGO off, -trimpath), for every target: a pull request learns that
	# a target does not compile or link without waiting for a release.
	for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
		step "release build for $target"
		CGO_ENABLED=0 GOOS=${target%/*} GOARCH=${target#*/} go build -tags connect2 -trimpath -o /dev/null ./cmd/hsulab
	done

	step "generated files are current"
	before=$(tree)
	go generate ./...
	go run -tags connect2 ./tools/gendocs docs/commands
	if [ "$(tree)" != "$before" ]; then
		git status --short
		echo "generated files are out of date: run mise run generate and commit the result" >&2
		exit 1
	fi

	step "shell scripts parse"
	# sh stops a script at a syntax error with exit status 0, so a broken container test would pass silently.
	for f in install.sh tools/*.sh; do sh -n "$f"; done

	step "install.sh"
	if command -v shellcheck >/dev/null 2>&1; then
		shellcheck install.sh
	elif [ "${CI:-}" = true ] && [ "$host" = linux ]; then
		echo "shellcheck is missing" >&2
		exit 1
	else
		echo "shellcheck not installed; skipped (CI runs it on Linux)"
	fi
fi

if command -v pwsh >/dev/null 2>&1; then
	step "install.ps1 parses"
	pwsh -NoProfile -Command '$e = $null; [System.Management.Automation.Language.Parser]::ParseFile("install.ps1", [ref]$null, [ref]$e) | Out-Null; if ($e) { $e | Format-List; exit 1 }'
fi

if [ "$host" != windows ] && [ "${GITHUB_REF_TYPE:-}" != tag ]; then
	step "real sshd login through the tunnel binding, and hsulabd on the newest release's state (containers)"
	if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
		sh tools/realsshd.sh
		# Tag builds use the release workflow's smoke job against the previous published release.
		newest=$(git ls-remote --tags --refs origin 'v*' | sed 's|.*/||' | grep -v -- - | sort -V | tail -n 1)
		sh tools/daemonsmoke.sh "$newest"
	elif [ "${CI:-}" = true ] && [ "$host" = linux ]; then
		echo "docker is missing: the real-sshd test cannot run" >&2
		exit 1
	else
		echo "docker not available; skipped (CI runs it on Linux)"
	fi
fi

step "tests (race)"
go test -race ./...
go test -tags connect2 ./internal/apicoverage -run "^TestPortalCommandsParse$"
# Help, messages and the agent guide name only commands of the released command tree.
go test -tags connect2 ./internal/app -run "^(TestCommandReferencesExist|TestSuggestions)$"

step "Connect 2 isolated network and signing tests"
go test -race -tags connect2 ./internal/daemon/mesh ./pkg/connectedge
go test -race -tags connect2 -run '^Test(Mesh|Overlay)' \
	./internal/daemon/directory ./internal/daemon/keys ./internal/daemon/localapi ./internal/daemon/policystore \
	./internal/daemon/sshd ./internal/cmd/connectcmd ./internal/cmd/machinecmd ./internal/cmd/daemoncmd ./internal/cmd/sshcmd

step "CI OK"
