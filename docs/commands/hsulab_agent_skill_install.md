## hsulab agent skill install

Write the hsulab skill into an agent's skills directory

### Synopsis

Write the hsulab skill (SKILL.md) into a skills directory, as <dir>/hsulab/, so coding
agents load it automatically. --target picks a user-level directory:
  claude  ~/.claude/skills (Claude Code, the default)
  codex   ~/.agents/skills (Codex)
--dir writes into any skills directory instead, such as a repository's .claude/skills.
A different existing file is kept unless --force is given. `hsulab update` refreshes
the installed copies that nobody has edited.

```
hsulab agent skill install [flags]
```

### Examples

```
  hsulab agent skill install
  hsulab agent skill install --target codex
  hsulab agent skill install --dir .claude/skills --force
```

### Options

```
      --dir string           skills directory to install into (the skill goes in <dir>/hsulab)
      --force[=true|false]   overwrite files that differ from this version's skill
  -h, --help[=true|false]    help for install
      --target string        agent whose user-level skills directory to use: claude or codex (default "claude")
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab agent skill](hsulab_agent_skill.md)	 - Install the hsulab Agent Skill for coding agents

