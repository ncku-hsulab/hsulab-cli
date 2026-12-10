## hsulab connect doctor

Find where a connection to the relay, a machine or its sshd stops (read-only)

### Synopsis

Tests each relay transport on its own (QUIC on UDP 443, TLS on TCP 443, the WebSocket
wss://relay.hsulab.net/v1/ws and the WebSocket tunnel wss://connect.hsulab.net/v1/tunnel, which
works through proxies that inspect TLS). The WebSocket stages cover DNS, the socket or proxy CONNECT,
outer TLS, HTTP upgrade, inner TLS (ws-tunnel), and the relay's Hello. Each stage shows its elapsed
time and result. The WebSocket probes use the same per-attempt budget as the dial. With a machine it then opens the
tunnel the way ssh does and waits for sshd's first line.

The doctor leaves SSH config and SSH certificates untouched. Machine checks refresh the Portal access
token when it has expired, as every signed-in command does. TLS and host-key checks stay enabled. A stage that
didn't run is "skipped". The exit code is 0 on success.

JSON includes transports[].proxy (host and optional port, or "" for direct). When a WebSocket upgrade
receives a response, transports[].http_status is its HTTP status. The tls stage includes issuer_cn
when the peer certificate names an issuer.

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

