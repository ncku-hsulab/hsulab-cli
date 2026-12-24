## hsulab token

Manage your API tokens (API 權杖) for scripts and CI

### Synopsis

An API 權杖 lets a script or CI call the Portal API as you, without signing in: set it in
HSULAB_TOKEN and the CLI sends it instead of your sign-in.

Each token has scopes (what it may do) and an end date, at most a year away; the Portal reminds
you seven days before it ends. The secret is shown once, when it is created or rotated. Tokens
never get administrator rights, and automation accounts can't have them.

Managing tokens needs your signed-in session (hsulab auth login), and creating or rotating one
needs a recent identity check (hsulab auth verify).

### Examples

```
  hsulab token scopes
  hsulab token create --name ci-deploy --scope apps:read --scope apps:write --expires 90d
  HSULAB_TOKEN=hsp_… hsulab app list
  hsulab token list
  hsulab token rotate ci-deploy
  hsulab token revoke-previous ci-deploy
  hsulab token revoke ci-deploy
```

### Options

```
  -h, --help[=true|false]   help for token
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab](hsulab.md)	 - Work with HsuLab Portal, Connect machines and website from the command line
* [hsulab token create](hsulab_token_create.md)	 - Create an API token; the secret is shown once
* [hsulab token list](hsulab_token_list.md)	 - List your API tokens, active and ended
* [hsulab token revoke](hsulab_token_revoke.md)	 - Revoke a token; it stops working at once
* [hsulab token revoke-previous](hsulab_token_revoke-previous.md)	 - End a rotated token's old secret now
* [hsulab token rotate](hsulab_token_rotate.md)	 - Give a token a new secret; the old one keeps working for a while
* [hsulab token scopes](hsulab_token_scopes.md)	 - List the scopes a token can have

