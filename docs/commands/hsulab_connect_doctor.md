## hsulab connect doctor

Find where a connection to the relay, a machine or its sshd stops (read-only)

### Synopsis

Tests each relay transport on its own (QUIC on UDP 443, TLS on TCP 443, the WebSocket
wss://relay.hsulab.net/v1/ws and the WebSocket tunnel wss://connect.hsulab.net/v1/tunnel, which
works through proxies that inspect TLS) through DNS, the socket, TLS, the WebSocket upgrade and the relay's Hello,
and shows the time and result of each stage and what to do next. With a machine it then opens the
tunnel the way ssh does and waits for sshd's first line.

It only reads: it doesn't sign, change a policy, mount or the SSH config, get a certificate or log in,
and it never turns TLS or host-key checks off. A stage that didn't run is "skipped". The exit code is
0 when nothing failed.

Getting a certificate or seeing the machine in the Portal doesn't mean SSH works; this command shows
the stage that does.

```
hsulab connect doctor [machine] [flags]
```

### Examples

```
  hsulab connect doctor
  hsulab connect doctor gpu1
  hsulab connect doctor gpu1 -o json
```

### Options

```
  -h, --help[=true|false]   help for doctor
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect](hsulab_connect.md)	 - Reach HsuLab machines through local forwards (HsuLab Connect)

