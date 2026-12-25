#!/bin/sh
# Daemon update smoke test: the previous release's hsulabd enrolls and runs against an offline relay and Portal
# (tools/smokeworld), so it writes the state an enrolled machine has; then this commit's hsulabd must start on that state
# and carry it. Runs as root in a throwaway Debian container with OpenSSH.
#
#   sh tools/daemonsmoke.sh <previous tag>     e.g. sh tools/daemonsmoke.sh v0.1.29
#
# The previous daemon is installed with install.sh (checksums checked), enrolled with a throwaway signer, and connected
# to smokeworld's relay, which serves a signed directory snapshot and a revocation batch (a grant and a signed device-key
# revocation). The previous daemon must have written its policy with the revocations, the directory state, the Portal key
# set, the principals index and the tunnel table. The new daemon must then start on those files, report the same
# revocation sequence and policy version to the relay, keep running without errors, keep the enrollment and keep the
# owner in the principals index. Nothing reaches production: the relay and Portal are local, and updates are off.
# The new daemon also rewrites the principals helper for its own command line.
set -eu

prev=${1:?usage: daemonsmoke.sh <previous release tag>}
arch=$(go env GOARCH)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -tags connect2 -o "$work/hsulab" ./cmd/hsulab
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -o "$work/smokeworld" ./tools/smokeworld
cp install.sh "$work/install.sh"

docker run --rm --platform "linux/$arch" -e PREV="$prev" -v "$work:/w:ro" \
	--add-host relay.smoke:127.0.0.1 --add-host portal.smoke:127.0.0.1 debian:trixie-slim sh -ec '
	export DEBIAN_FRONTEND=noninteractive
	apt-get update -qq >/dev/null
	apt-get install -y -qq --no-install-recommends ca-certificates curl jq openssh-server >/dev/null 2>&1
	# No systemd in the container: sshd reloads succeed without one.
	printf "#!/bin/sh\nexit 0\n" > /usr/local/bin/systemctl && chmod 755 /usr/local/bin/systemctl
	useradd -m -s /bin/sh -p "*" hsulab-test
	mkdir -p /etc/hsulab /var/lib/hsulabd /run/sshd /tmp/world
	ssh-keygen -q -t ed25519 -N "" -f /root/ca && cp /root/ca.pub /etc/hsulab/ssh_ca.pub
	HSULAB_VERSION="$PREV" HSULAB_INSTALL_DIR=/opt/prev HSULAB_NO_COMPLETION=1 sh /w/install.sh >/dev/null
	echo "previous: $(/opt/prev/hsulab version -o json | jq -r .version)"

	/w/smokeworld init /tmp/world
	/w/smokeworld serve /tmp/world 127.0.0.1:7443 127.0.0.1:8443 > /tmp/world.log 2>&1 &
	# The daemons trust the throwaway CA of relay.smoke and portal.smoke only.
	export SSL_CERT_FILE=/tmp/world/ca.pem
	cat > /var/lib/hsulabd/settings.json <<JSON
{"autoUpdate":false,"portalOrigin":"https://portal.smoke:8443","relay":{"host":"relay.smoke","quicAddr":"127.0.0.1:9","tcpAddr":"127.0.0.1:7443","wsUrl":"ws://127.0.0.1:9/v1/ws"}}
JSON
	chmod 600 /var/lib/hsulabd/settings.json

	fail() {
		echo "$1"; echo "-- daemon log:"; cat "$2"; echo "-- smokeworld:"; cat /tmp/world.log
		echo "-- state:"; ls -l /var/lib/hsulabd /etc/hsulab; jq -c "{revocationSeq, revokedKeys, revokedDeviceKeys, revokedGrants}" /var/lib/hsulabd/policy.json 2>/dev/null || true
		exit 1
	}
	wait_api() {
		for _ in $(seq 1 100); do "$1" daemon status -o json >/dev/null 2>&1 && return 0; sleep 0.1; done
		fail "$1 daemon did not answer" "$2"
	}
	# wait_for <seconds> <shell condition>
	wait_for() {
		n=$(($1 * 10)); shift
		for _ in $(seq 1 "$n"); do sh -c "$1" && return 0; sleep 0.1; done
		return 1
	}

	/opt/prev/hsulab daemon run > /tmp/prev.log 2>&1 &
	pid=$!
	wait_api /opt/prev/hsulab /tmp/prev.log
	/opt/prev/hsulab daemon identity -o json | /w/smokeworld genesis /tmp/world > /tmp/genesis.json
	/opt/prev/hsulab daemon genesis --file /tmp/genesis.json -o json
	kill -TERM "$pid"; wait "$pid" || true
	# Started again on its own state, it connects, applies the policy and takes the snapshot and the revocations.
	/opt/prev/hsulab daemon run >> /tmp/prev.log 2>&1 &
	pid=$!
	wait_api /opt/prev/hsulab /tmp/prev.log
	state_written="[ -f /etc/hsulab/ssh_principals.json ] && [ -f /var/lib/hsulabd/directory-state.json ] && [ -f /var/lib/hsulabd/portal-keys.json ] &&
		jq -e \".revocationSeq == 2 and ((.revokedKeys // .revokedDeviceKeys) | length) == 1 and (.revokedGrants | length) == 1\" /var/lib/hsulabd/policy.json >/dev/null"
	wait_for 30 "$state_written" || fail "the previous daemon did not write the enrolled state (policy with revocations, directory, keys, index)" /tmp/prev.log
	sleep 1
	kill -TERM "$pid"; wait "$pid" || true
	echo "previous daemon state:"; ls -l /var/lib/hsulabd /etc/hsulab
	jq -c "{revocationSeq, revokedKeys, revokedDeviceKeys, revokedGrants}" /var/lib/hsulabd/policy.json
	cp /var/lib/hsulabd/policy.json /tmp/policy.prev.json

	/w/hsulab daemon run > /tmp/new.log 2>&1 &
	pid=$!
	wait_api /w/hsulab /tmp/new.log
	new=$(/w/hsulab version -o json | jq -r .version)
	# The new daemon tells the relay what it carried over: the revocation sequence and the policy version.
	wait_for 30 "jq -e --arg v \"$new\" \"select(.daemonVersion == \\\$v)\" /tmp/world/hellos.jsonl >/dev/null 2>&1" ||
		fail "the new daemon did not reach the relay" /tmp/new.log
	jq -c --arg v "$new" "select(.daemonVersion == \$v) | {daemonVersion, revocationsSeen, policyVersion}" /tmp/world/hellos.jsonl | head -n 1
	jq -e --arg v "$new" "select(.daemonVersion == \$v) | (.revocationsSeen == \"2\" and .policyVersion == \"1\")" /tmp/world/hellos.jsonl >/dev/null ||
		fail "the new daemon lost the revocations or the policy of the previous state" /tmp/new.log
	sleep 10
	kill -0 "$pid" 2>/dev/null || fail "the new daemon exited on the previous state" /tmp/new.log
	/w/hsulab daemon status -o json > /tmp/status.json
	jq -c "{daemonVersion, machineId, policyVersion, connected}" /tmp/status.json
	jq -e ".machineId != null and .machineId != \"\" and .policyVersion == 1 and .connected == true" /tmp/status.json >/dev/null ||
		fail "the new daemon lost the enrollment or the relay" /tmp/new.log
	if grep "level=ERROR" /tmp/new.log; then fail "the new daemon logged errors" /tmp/new.log; fi
	# The key revocation is recorded under the member it names, from the signed document that the relay sent again.
	jq -e ".revocationSeq == 2 and ([.revokedKeys[] | keys[]] | length) == 1 and (has(\"revokedDeviceKeys\") | not) and (.revokedGrants | length) == 1" /var/lib/hsulabd/policy.json >/dev/null ||
		fail "the new daemon lost revocations in its policy file" /tmp/new.log
	jq -e --arg acc hsulab-test ".enabled == true and ([.entries[] | select(.grantId == \"owner\") | .accounts[]] | index(\$acc) != null)" /etc/hsulab/ssh_principals.json >/dev/null ||
		{ cat /etc/hsulab/ssh_principals.json; fail "the new daemon did not keep the owner in the principals index" /tmp/new.log; }
	# The principals helper names this version of the command, rewritten at start (tools/realsshd.sh logs in through one).
	grep -q " connect ssh principals " /usr/local/libexec/hsulabd-principals ||
		{ cat /usr/local/libexec/hsulabd-principals; fail "the new daemon kept the previous principals helper" /tmp/new.log; }
	kill -TERM "$pid"; wait "$pid" || true
	echo "daemon update smoke test OK"
'
