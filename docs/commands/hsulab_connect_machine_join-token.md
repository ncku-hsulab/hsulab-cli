## hsulab connect machine join-token

Create a join token for bulk lab enrollment (signed by your device key)

### Synopsis

Creates a lab join token: the secret is shown once, and only its hash is sent to Connect,
inside a document signed by your CLI device key. Portal cannot create join tokens. Machines
that join with a token pin the issuing administrator’s chain and start with no grants.

```
hsulab connect machine join-token [flags]
```

### Options

```
      --count int           how many machines may join with this token (1-1000) (default 1)
      --expires duration    how long the token is valid (at most 168h) (default 1h0m0s)
  -h, --help[=true|false]   help for join-token
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect machine](hsulab_connect_machine.md)	 - Enroll and manage machines running hsulabd

