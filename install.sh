#!/bin/sh
# Install the HsuLab CLI (hsulab) from GitHub Releases.
#
#   curl -fsSL https://raw.githubusercontent.com/ncku-hsulab/hsulab-cli/main/install.sh | sh
#
# Environment:
#   HSULAB_VERSION      release tag to install (default: latest)
#   HSULAB_INSTALL_DIR  target directory (default: $HOME/.local/bin)
#   HSULAB_NO_COMPLETION=1  do not set up shell completion (`hsulab completion install`)
#
# The archive is checked against checksums.txt. When cosign is installed, the Sigstore
# signature on checksums.txt is verified as well (hsulab update always verifies it).
set -eu

repo="ncku-hsulab/hsulab-cli"
install_dir="${HSULAB_INSTALL_DIR:-$HOME/.local/bin}"

fail() {
	printf 'hsulab install: %s\n' "$1" >&2
	exit 1
}

need() {
	command -v "$1" >/dev/null 2>&1 || fail "$1 is required"
}

need curl
need tar
need uname

case "$(uname -s)" in
Linux) os=linux ;;
Darwin) os=darwin ;;
*) fail "unsupported system $(uname -s); on Windows use install.ps1" ;;
esac
case "$(uname -m)" in
x86_64 | amd64) arch=amd64 ;;
arm64 | aarch64) arch=arm64 ;;
*) fail "unsupported architecture $(uname -m)" ;;
esac

version="${HSULAB_VERSION:-}"
if [ -z "$version" ]; then
	version=$(curl -fsSL "https://api.github.com/repos/$repo/releases/latest" |
		sed -n 's/.*"tag_name": *"\(v[^"]*\)".*/\1/p' | head -n 1)
	[ -n "$version" ] || fail "could not determine the latest release"
fi
case "$version" in
v[0-9]*) ;;
*) fail "invalid version $version" ;;
esac

archive="hsulab_${version#v}_${os}_${arch}.tar.gz"
base="https://github.com/$repo/releases/download/$version"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

printf 'Downloading hsulab %s for %s/%s…\n' "$version" "$os" "$arch"
curl -fsSL -o "$tmp/$archive" "$base/$archive"
curl -fsSL -o "$tmp/checksums.txt" "$base/checksums.txt"

if command -v cosign >/dev/null 2>&1; then
	curl -fsSL -o "$tmp/checksums.txt.sigstore.json" "$base/checksums.txt.sigstore.json"
	cosign verify-blob "$tmp/checksums.txt" \
		--bundle "$tmp/checksums.txt.sigstore.json" \
		--certificate-oidc-issuer https://token.actions.githubusercontent.com \
		--certificate-identity "https://github.com/$repo/.github/workflows/release.yml@refs/tags/$version" \
		>/dev/null 2>&1 || fail "signature verification failed"
	printf 'Signature verified.\n'
fi

expected=$(awk -v name="$archive" '$2 == name { print $1 }' "$tmp/checksums.txt")
[ -n "$expected" ] || fail "checksums.txt has no entry for $archive"
if command -v sha256sum >/dev/null 2>&1; then
	actual=$(sha256sum "$tmp/$archive" | awk '{ print $1 }')
else
	actual=$(shasum -a 256 "$tmp/$archive" | awk '{ print $1 }')
fi
[ "$expected" = "$actual" ] || fail "checksum mismatch for $archive"

tar -xzf "$tmp/$archive" -C "$tmp" hsulab
mkdir -p "$install_dir"
install -m 0755 "$tmp/hsulab" "$install_dir/hsulab"
printf 'Installed %s\n' "$install_dir/hsulab"

case ":$PATH:" in
*":$install_dir:"*) ;;
*)
	# shellcheck disable=SC2016 # print the literal $PATH for the user to paste
	printf 'Add %s to your PATH, e.g.:\n  export PATH="%s:$PATH"\n' "$install_dir" "$install_dir"
	;;
esac
# The Go command does the work: it detects the shell from $SHELL, skips unknown shells and
# prints one line saying what it changed and how to undo it.
if [ "${HSULAB_NO_COMPLETION:-}" != 1 ]; then
	"$install_dir/hsulab" completion install --auto || true
fi
printf 'Next: hsulab auth login | Trusted personal computer: hsulab connect machine add --personal | Shared: hsulab connect machine add --code | Discover: hsulab connect --help\n'
printf 'Run hsulab as yourself, without sudo: it asks for sudo when a step needs it.\n'
