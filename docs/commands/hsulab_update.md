## hsulab update

Install the latest release of the CLI

### Synopsis

Download the latest release from GitHub and replace this binary.

The release's checksums are signed with Sigstore by this repository's release workflow;
the update is installed only if that signature and the archive checksum both verify.
Nothing is ever installed automatically: terminals show a notice at most once a day,
which HSULAB_NO_UPDATE_NOTIFIER=1 or `hsulab config set update_notifier false` turns off.
After an update, shell completion scripts installed with `hsulab completion install` and unedited
agent skills installed with `hsulab agent skill install` are rewritten by the new version.

```
hsulab update [flags]
```

### Options

```
      --check[=true|false]   only report whether an update is available
  -h, --help[=true|false]    help for update
  -y, --yes[=true|false]     do not ask for confirmation
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab](hsulab.md)	 - Work with HsuLab Portal, Connect machines and website from the command line

