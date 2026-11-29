## hsulab completion install

Install completion for your shell

### Synopsis

Install tab completion for the given shell (default: detected from $SHELL, or PowerShell
on Windows). Writes the script to a directory hsulab owns and adds one marked block to the
shell's rc file; running it again updates both. Open a new shell to use it.

```
hsulab completion install [flags]
```

### Examples

```
  hsulab completion install
  hsulab completion install --shell fish
```

### Options

```
  -h, --help[=true|false]   help for install
      --shell string        zsh, bash, fish or powershell (default: detected)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab completion](hsulab_completion.md)	 - Set up shell completion (zsh, bash, fish, PowerShell)

