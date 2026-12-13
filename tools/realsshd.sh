#!/bin/sh
# Real-sshd login test: builds the Linux hsulab binary and the sshd package's test binary, then runs
# TestRealSSHDTunnelBinding as root in throwaway containers with the distributions' own OpenSSH, so a
# Portal-certificate login goes through a real sshd, its %C and the principals helper run as nobody. The test writes
# production paths (/etc/hsulab, /usr/local/libexec), so it only ever runs inside a container.
set -eu

images="ubuntu:24.04 debian:trixie-slim"
arch=$(go env GOARCH)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -tags connect2 -o "$work/hsulab" ./cmd/hsulab
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -tags connect2 -c -o "$work/sshd.test" ./internal/daemon/sshd

for image in $images; do
	printf -- '-- %s\n' "$image"
	docker run --rm --platform "linux/$arch" -v "$work:/w:ro" "$image" sh -ec '
		export DEBIAN_FRONTEND=noninteractive
		apt-get update -qq >/dev/null
		apt-get install -y -qq --no-install-recommends openssh-server >/dev/null
		ssh -V 2>&1 || true
		install -m 0755 /w/hsulab /usr/local/bin/hsulab-test
		HSULAB_REAL_SSHD_BINARY=/usr/local/bin/hsulab-test /w/sshd.test -test.run "^TestRealSSHDTunnelBinding$" -test.v -test.count=1
		HSULAB_REAL_SSHD_BINARY=/usr/local/bin/hsulab-test /w/sshd.test -test.run "^TestRealOverlaySSH$" -test.v -test.count=1
	'
done
