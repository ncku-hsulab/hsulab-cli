## hsulab site taxonomy change

Create, update or delete a category or series (editors)

### Synopsis

Actions: create-category, update-category, delete-category, create-series, update-series, delete-series.
Fields are the website API's (see TaxonomyChange in its OpenAPI): e.g. slug, nameZh, nameEn, id, version, expectedPosts.
Deletions need expectedPosts, the number of posts you saw in the category or series.

```
hsulab site taxonomy change <action> -F key=value… [flags]
```

### Examples

```
  hsulab site taxonomy change create-category -F slug=infrastructure -F nameZh=基礎設施 -F nameEn=Infrastructure
  hsulab site taxonomy change delete-series -F id=… -F version=2 -F expectedPosts=0
```

### Options

```
  -F, --field stringArray   field key=value (JSON values allowed)
  -h, --help[=true|false]   help for change
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab site taxonomy](hsulab_site_taxonomy.md)	 - Post categories, series and the IDs used in content files

