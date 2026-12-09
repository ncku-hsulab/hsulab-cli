#!/bin/sh
# Daemon update smoke test: the previous release's hsulabd enrolls and writes the state an enrolled machine has, then
# this commit's hsulabd must start on that state and serve it. Runs as root in a throwaway Debian container with
# OpenSSH, so Portal-certificate mode really installs its drop-in, index and tunnel table.
#
#   sh tools/daemonsmoke.sh <previous tag>     e.g. sh tools/daemonsmoke.sh v0.1.29
#
# The previous daemon is installed with install.sh (checksums checked) and enrolled offline with a throwaway signer
# (tools/smokegenesis). It never reaches production: the relay points at a closed loopback port and automatic updates
# are off. Checks on the new daemon: it keeps running, answers `daemon status` with the enrolled machine and policy
# version 1, logs no ERROR, rewrites the principals index in the current layout with the owner's entry, and rewrites
# the principals helper for its own command line.
set -eu

prev=${1:?usage: daemonsmoke.sh <previous release tag>}
arch=$(go env GOARCH)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -o "$work/hsulab" ./cmd/hsulab
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -o "$work/smokegenesis" ./tools/smokegenesis
cp install.sh "$work/install.sh"

docker run --rm --platform "linux/$arch" -e PREV="$prev" -v "$work:/w:ro" debian:trixie-slim sh -ec '
	export DEBIAN_FRONTEND=noninteractive
	apt-get update -qq >/dev/null
	apt-get install -y -qq --no-install-recommends ca-certificates curl jq openssh-server >/dev/null 2>&1
	# No systemd in the container: sshd reloads succeed without one.
	printf "#!/bin/sh\nexit 0\n" > /usr/local/bin/systemctl && chmod 755 /usr/local/bin/systemctl
	useradd -m -s /bin/sh -p "*" hsulab-test
	mkdir -p /etc/hsulab /var/lib/hsulabd /run/sshd
	ssh-keygen -q -t ed25519 -N "" -f /root/ca && cp /root/ca.pub /etc/hsulab/ssh_ca.pub
	# Settings an installer would write, with the relay on a closed port and automatic updates off.
	cat > /var/lib/hsulabd/settings.json <<JSON
{"autoUpdate":false,"relay":{"host":"127.0.0.1","quicAddr":"127.0.0.1:9","tcpAddr":"127.0.0.1:9","wsUrl":"ws://127.0.0.1:9/v1/ws"}}
JSON
	chmod 600 /var/lib/hsulabd/settings.json

	HSULAB_VERSION="$PREV" HSULAB_INSTALL_DIR=/opt/prev HSULAB_NO_COMPLETION=1 sh /w/install.sh >/dev/null
	echo "previous: $(/opt/prev/hsulab version -o json | jq -r .version)"

	wait_api() {
		for _ in $(seq 1 100); do "$1" daemon status -o json >/dev/null 2>&1 && return 0; sleep 0.1; done
		echo "$1 daemon did not answer"; cat "$2"; return 1
	}
	/opt/prev/hsulab daemon run > /tmp/prev.log 2>&1 &
	pid=$!
	wait_api /opt/prev/hsulab /tmp/prev.log
	/opt/prev/hsulab daemon identity -o json | /w/smokegenesis > /tmp/genesis.json
	/opt/prev/hsulab daemon genesis --file /tmp/genesis.json -o json
	kill -TERM "$pid"; wait "$pid" || true
	# Started again on its own state, it applies the policy: the Portal-certificate drop-in and the principals index.
	/opt/prev/hsulab daemon run >> /tmp/prev.log 2>&1 &
	pid=$!
	wait_api /opt/prev/hsulab /tmp/prev.log
	for _ in $(seq 1 100); do [ -f /etc/hsulab/ssh_principals.json ] && break; sleep 0.1; done
	sleep 2
	kill -TERM "$pid"; wait "$pid" || true
	echo "previous daemon state:"; ls -la /var/lib/hsulabd /etc/hsulab
	jq -e ".enabled == true" /etc/hsulab/ssh_principals.json >/dev/null || { echo "the previous daemon did not enable Portal-certificate mode"; cat /tmp/prev.log; exit 1; }

	/w/hsulab daemon run > /tmp/new.log 2>&1 &
	pid=$!
	wait_api /w/hsulab /tmp/new.log
	sleep 10
	kill -0 "$pid" 2>/dev/null || { echo "the new daemon exited on the previous state:"; cat /tmp/new.log; exit 1; }
	# The relay is unreachable on purpose, so "problem" names the transport; only the enrollment is checked.
	/w/hsulab daemon status -o json > /tmp/status.json
	jq -c "{daemonVersion, machineId, policyVersion}" /tmp/status.json
	jq -e ".machineId != null and .machineId != \"\" and .policyVersion == 1" /tmp/status.json >/dev/null ||
		{ echo "the new daemon lost the enrollment"; cat /tmp/new.log; exit 1; }
	if grep "level=ERROR" /tmp/new.log; then echo "the new daemon logged errors"; cat /tmp/new.log; exit 1; fi
	jq -e --arg acc hsulab-test ".enabled == true and ([.entries[] | select(.grantId == \"owner\") | .accounts[]] | index(\$acc) != null)" /etc/hsulab/ssh_principals.json >/dev/null ||
		{ echo "the new daemon did not keep the owner in the principals index:"; cat /etc/hsulab/ssh_principals.json; cat /tmp/new.log; exit 1; }
	# The principals helper names this version of the command, rewritten at start (tools/realsshd.sh logs in through one).
	grep -q " connect ssh principals " /usr/local/libexec/hsulabd-principals ||
		{ echo "the new daemon kept the previous principals helper:"; cat /usr/local/libexec/hsulabd-principals; cat /tmp/new.log; exit 1; }
	kill -TERM "$pid"; wait "$pid" || true
	echo "daemon update smoke test OK"
'
