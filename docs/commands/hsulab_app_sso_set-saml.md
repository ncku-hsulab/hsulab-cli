## hsulab app sso set-saml

Configure SAML for an application from its service-provider metadata

### Synopsis

Replace the application's SAML settings. A disabled application rejects every sign-in; --enable enables it after saving.

```
hsulab app sso set-saml <app> [flags]
```

### Examples

```
  hsulab app sso set-saml nas --metadata @sp-metadata.xml --name-id username --enable
```

### Options

```
      --enable[=true|false]      enable the application after saving (no effect when it is already enabled)
      --encrypted[=true|false]   encrypt assertions
  -h, --help[=true|false]        help for set-saml
      --metadata string          SP metadata XML, @file or - for stdin (required)
      --name-id string           NameID: subject, username or email (default "subject")
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab app sso](hsulab_app_sso.md)	 - Show and configure an application's OIDC or SAML settings

