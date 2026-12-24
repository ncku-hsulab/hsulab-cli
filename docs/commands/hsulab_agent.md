## hsulab agent

Help coding agents use the CLI: guide, skill and prompt

### Synopsis

Coding agents such as Claude Code and Codex can work on the website and Portal through
this CLI with the user's own permissions. guide prints the instructions they should follow,
skill install puts the same instructions where agents load skills automatically, and prompt
prints a message to paste into an agent session.

The guide is built into this binary, so it always matches this version.

### Options

```
  -h, --help[=true|false]   help for agent
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab](hsulab.md)	 - Work with HsuLab Portal, Connect machines and website from the command line
* [hsulab agent guide](hsulab_agent_guide.md)	 - Print the agent guide (the hsulab skill) for this CLI version
* [hsulab agent prompt](hsulab_agent_prompt.md)	 - Print a prompt to paste into a coding agent session
* [hsulab agent skill](hsulab_agent_skill.md)	 - Install the hsulab Agent Skill for coding agents

