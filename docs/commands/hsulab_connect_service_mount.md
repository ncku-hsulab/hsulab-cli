## hsulab connect service mount

Mount a published service on this computer (the same as connect on)

```
hsulab connect service mount <service>.<machine> [flags]
```

### Options

```
  -h, --help[=true|false]   help for mount
      --port int            listen on this local port instead of the service's port (for example when a local program already uses it)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect service](hsulab_connect_service.md)	 - Published services you can use, and their mounts on this computer

