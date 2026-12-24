## hsulab api

Make an authenticated request to the Portal or website API

### Synopsis

Send an authenticated request and print the response body.

The path is relative to the Portal origin (or the website API origin with --site), for
example /api/v1/admin/app-routes. The Portal's OpenAPI description is at /api/openapi.json
and the website's at /api/v1/openapi.json.

Fields: -f key=value sends a string; -F key=value sends JSON (numbers, true/false, null,
arrays, objects, or @file to read JSON from a file). Fields become the JSON body for
POST/PUT/PATCH/DELETE and query parameters for GET. Nested keys use dots: -F upstream.port=8080.

```
hsulab api <path> [flags]
```

### Examples

```
  hsulab api /api/v1/me
  hsulab api /api/v1/admin/app-routes --jq '.routes[].hostname'
  hsulab api -X PATCH /api/v1/admin/app-routes/ID -F enabled=false -F expectedRevision=3
  hsulab api --site /api/v1/content -q kind=blog
  hsulab api -X POST /api/v1/admin/users --input user.json
```

### Options

```
  -F, --field stringArray       add a JSON field key=value
  -h, --help[=true|false]       help for api
  -i, --include[=true|false]    print the HTTP status and headers to stderr
      --input string            read the request body from a file (- for stdin)
  -X, --method string           HTTP method (default GET, or POST when fields are given)
  -q, --query stringArray       add a query parameter key=value
  -f, --raw-field stringArray   add a string field key=value
      --site[=true|false]       send to the website API instead of the Portal
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab](hsulab.md)	 - Work with HsuLab Portal, Connect machines and website from the command line

