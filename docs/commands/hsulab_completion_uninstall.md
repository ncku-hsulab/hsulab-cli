## hsulab completion uninstall

Remove hsulab completion from your shell configuration

### Synopsis

Remove the marked hsulab block from the shell's rc file and delete the completion script.
Defaults to the detected shell; --all removes it from every shell.

```
hsulab completion uninstall [flags]
```

### Options

```
      --all[=true|false]    remove completion from every shell
  -h, --help[=true|false]   help for uninstall
      --shell string        zsh, bash, fish or powershell (default: detected)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab completion](hsulab_completion.md)	 - Set up shell completion (zsh, bash, fish, PowerShell)

