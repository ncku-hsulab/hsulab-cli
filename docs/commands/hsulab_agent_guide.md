## hsulab agent guide

Print the agent guide (the hsulab skill) for this CLI version

### Synopsis

Print the instructions coding agents follow when they use hsulab: sign-in, output and
exit codes, content and Portal recipes, and what to ask the user before doing.
The text is printed as is; with --output json or yaml it is wrapped as {"guide": "…"}.

```
hsulab agent guide [flags]
```

### Options

```
      --front-matter[=true|false]   include the skill's YAML front matter
  -h, --help[=true|false]           help for guide
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab agent](hsulab_agent.md)	 - Help coding agents use the CLI: guide, skill and prompt

