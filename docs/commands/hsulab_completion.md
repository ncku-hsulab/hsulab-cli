## hsulab completion

Set up shell completion (zsh, bash, fish, PowerShell)

### Synopsis

Install, inspect or remove tab completion for hsulab.

`hsulab completion install` writes the completion script to a directory hsulab owns
(`${XDG_DATA_HOME:-~/.local/share}/hsulab/completions/<shell>`; fish uses
`~/.config/fish/completions/hsulab.fish`, which needs no setup). The only change to your
shell configuration is one marked block in its rc file (`~/.zshrc`, `~/.bashrc` or the
PowerShell profile) between "# >>> hsulab completion >>>" and "# <<< hsulab completion <<<".
`hsulab completion uninstall` removes the block and the files again; `hsulab update`
refreshes the installed scripts.

`hsulab completion <shell>` prints a script instead, for setups you manage yourself.

### Options

```
  -h, --help[=true|false]   help for completion
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab](hsulab.md)	 - Work with HsuLab Portal, Connect machines and website from the command line
* [hsulab completion bash](hsulab_completion_bash.md)	 - Print the bash completion script
* [hsulab completion fish](hsulab_completion_fish.md)	 - Print the fish completion script
* [hsulab completion install](hsulab_completion_install.md)	 - Install completion for your shell
* [hsulab completion powershell](hsulab_completion_powershell.md)	 - Print the powershell completion script
* [hsulab completion status](hsulab_completion_status.md)	 - Show which shells have hsulab completion installed
* [hsulab completion uninstall](hsulab_completion_uninstall.md)	 - Remove hsulab completion from your shell configuration
* [hsulab completion zsh](hsulab_completion_zsh.md)	 - Print the zsh completion script

