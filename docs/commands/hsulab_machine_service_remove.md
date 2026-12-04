## hsulab machine service remove

Stop publishing a service

### Synopsis

Removes the service from the machine's policy. People's grants to it stop working and the
app routes that use it are deleted. Asks first unless --yes is given.

```
hsulab machine service remove [machine] --name <name> [flags]
```

### Options

```
  -h, --help[=true|false]   help for remove
      --name string         service name
  -y, --yes[=true|false]    do not ask for confirmation
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab machine service](hsulab_machine_service.md)	 - List and change the services a machine publishes

