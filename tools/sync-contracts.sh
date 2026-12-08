#!/bin/sh
# Refresh the vendored API contracts and the rich-text schema, then regenerate the Go types.
# Used by `mise run sync-contracts` (sibling checkouts or production URLs) and by the daily
# drift check in the HsuLab cluster (hsulab-infra hsulab-contract-drift CronJob). Run it from the
# repository root.
#
# Each source is a file path or an http(s) URL:
#   PORTAL_OPENAPI   Portal public OpenAPI JSON   (default ../portal/apps/api/openapi.public.json,
#                    what production serves at /api/openapi.json; never the full openapi.json,
#                    whose internal operations production leaves out)
#   SITE_OPENAPI     website OpenAPI JSON         (default ../website/openapi/website-api.json)
#   RICHTEXT_SCHEMA  website rich-text schema     (default: printed by the website checkout
#                    in WEBSITE_DIR, default ../website, with bun)
#   CONNECT_OPENAPI  hsulab-connect OpenAPI YAML  (default ../hsulab-connect/api/openapi.yaml;
#                    "skip" keeps the vendored copy: it has no public URL)
#   HUGEICONS_PKG    the @hugeicons/core-free-icons package the Portal installs, for the
#                    `hsulab app icon search` name list (default
#                    ../portal/node_modules/@hugeicons/core-free-icons; "skip", or a missing
#                    default, keeps the committed list: the drift check has no checkout)
# JSON is re-indented by tools/jsonfmt, so a compact download compares byte for byte with the
# committed copy.
set -eu

[ -f go.mod ] && [ -d tools/trimspec ] || { echo "sync-contracts: run from the repository root" >&2; exit 2; }

portal="${PORTAL_OPENAPI:-../portal/apps/api/openapi.public.json}"
# The full export carries internal operations that production leaves out: syncing from it is
# what made the nightly drift check fail on 2026-12-07.
case "$portal" in
*/apps/api/openapi.json)
	echo "sync-contracts: $portal is the Portal's full export; use openapi.public.json (bun run openapi writes it)" >&2
	exit 2
	;;
esac
site="${SITE_OPENAPI:-../website/openapi/website-api.json}"
connect="${CONNECT_OPENAPI:-../hsulab-connect/api/openapi.yaml}"
richtext="${RICHTEXT_SCHEMA:-}"
website="${WEBSITE_DIR:-../website}"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# fetch SOURCE NAME: print a local path holding SOURCE (downloaded when it is a URL).
fetch() {
	case "$1" in
	http://* | https://*)
		curl -fsSL --retry 3 --retry-all-errors --max-time 60 -o "$tmp/$2" "$1"
		echo "$tmp/$2"
		;;
	*) echo "$1" ;;
	esac
}

# The Portal paths the CLI calls. Add a prefix here when a command starts using a new Portal area.
go run ./tools/trimspec -in "$(fetch "$portal" portal.json)" -out internal/api/portal/openapi.json \
	-title "HsuLab Portal API (CLI subset)" \
	-path /api/v1/me -path /api/v1/cli -path /api/v1/admin/app-routes \
	-path /api/v1/admin/apps -path /api/v1/admin/app-categories -path /api/v1/admin/users \
	-path /api/v1/apps -path /api/v1/admin/access-tokens -path /api/v1/admin/route-drafts -path /api/v1/admin/roles -path /api/v1/admin/api-tokens

go run ./tools/jsonfmt -in "$(fetch "$site" site.json)" -out internal/api/site/openapi.json

if [ -n "$richtext" ]; then
	go run ./tools/jsonfmt -in "$(fetch "$richtext" richtext.json)" -out internal/richtext/schema.json
else
	(cd "$website" && bun -e 'import { richTextSchema } from "./src/features/rich-text/server/rich-text-schema.server.ts"; console.log(JSON.stringify(richTextSchema(), null, 2))') >"$tmp/richtext.json"
	go run ./tools/jsonfmt -in "$tmp/richtext.json" -out internal/richtext/schema.json
fi

if [ "$connect" != skip ]; then
	cp "$(fetch "$connect" connect.yaml)" internal/api/connect/openapi.yaml
fi

hugeicons="${HUGEICONS_PKG:-../portal/node_modules/@hugeicons/core-free-icons}"
if [ "$hugeicons" != skip ] && { [ -n "${HUGEICONS_PKG:-}" ] || [ -d "$hugeicons" ]; }; then
	go run ./tools/genicons -pkg "$hugeicons" -out internal/cmd/application/hugeicons.txt
fi

go generate ./...
