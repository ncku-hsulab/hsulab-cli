# Working on hsulab-cli

Read `README.md` and `docs/ARCHITECTURE.md` first. When this checkout sits beside `portal/` and
`website/`, the workspace rules in `../portal/devtools/AGENTS.shared.md` and
`../portal/devtools/CODING_STYLE.md` apply as well.

- The servers own business rules and authorization. Do not add client-side permission checks or
  re-implement server validation; extend the Portal or website API (and its OpenAPI contract)
  instead, then run `mise run sync-contracts`.
- Every member-facing website/Portal operation gets a CLI command or an allowlist entry with a
  reason: map it in `internal/apicoverage` (`Site`/`Portal`, or the `…Exceptions` lists). Its
  test fails on unmapped, stale or nonexistent-command entries; `hsulab api` never counts.
- Production drift is checked daily inside the HsuLab cluster (not GitHub Actions); when the
  `HsuLabContractDrift` alert fires, sync from the production URLs as in `docs/RELEASING.md`.
- Generated files (`internal/api/*/…gen.go`, `internal/api/*/openapi.json`, `internal/richtext/schema.json`,
  `internal/cmd/application/hugeicons.txt`,
  `docs/commands/` including `manifest.json`) are
  never edited by hand.
- Keep each feature in its own `internal/cmd/<feature>` package; share code through `internal/`
  infrastructure packages only once a second feature needs it.
- Every command prints one value through `output.Printer` and reports failures as
  `clierr.Error`. Exit codes in `internal/clierr` are a public contract.
- Destructive commands confirm with `cmdutil.Confirm` and accept `--yes`.
- `skills/hsulab/SKILL.md` is the agent guide embedded in the binary (`hsulab agent guide`). When
  commands, flags, exit codes or safety rules change, update it in the same change and use only
  commands that exist in `docs/commands/` (`TestCommandReferencesExist` checks it, help and messages too).
- Never print, log or commit tokens or credentials; tests use fake servers (`internal/cmdtest`).
- Before committing run `mise run ci`. Product, security, API-contract and release decisions
  that are not documented need the maintainers' approval first.
