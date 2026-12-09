#!/bin/sh
# The one CI entry point (`mise run ci`). .github/workflows/ci.yml runs exactly this on Linux, macOS and Windows;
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
		GOOS=$goos golangci-lint run ./...
	done

	step "generated files are current"
	before=$(tree)
	go generate ./...
	go run ./tools/gendocs docs/commands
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

if [ "$host" != windows ]; then
	step "real sshd login through the tunnel binding, and hsulabd on the newest release's state (containers)"
	if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
		sh tools/realsshd.sh
		# The release workflow runs the same against the previous published release before it publishes.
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
# The daemon packages run once more uncached: their tests are the timing-sensitive ones.
go test -race -count=1 ./internal/daemon/...

step "CI OK"
