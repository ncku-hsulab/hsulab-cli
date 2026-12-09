## hsulab

Work with HsuLab Portal and website from the command line

### Synopsis

hsulab manages HsuLab Portal resources (app routes, SSO applications, accounts)
and website content through the same APIs and permissions as the web interface.

Output is a table on a terminal and JSON otherwise; use --output and --jq to choose.
Exit codes: 0 ok, 1 error, 2 usage, 3 not signed in, 4 forbidden, 5 conflict,
6 invalid input, 7 not found, 8 rate limited, 130 canceled.

### Options

```
  -h, --help[=true|false]   help for hsulab
      --jq string           filter JSON output with a jq expression
  -o, --output string       output format: table, json or yaml
```

### SEE ALSO

* [hsulab agent](hsulab_agent.md)	 - Help coding agents use the CLI: guide, skill and prompt
* [hsulab api](hsulab_api.md)	 - Make an authenticated request to the Portal or website API
* [hsulab app](hsulab_app.md)	 - Manage Portal applications: bookmarks, single sign-on apps and self-hosted services
* [hsulab approve](hsulab_approve.md)	 - Approve a signature your browser asked for
* [hsulab auth](hsulab_auth.md)	 - Sign in to the Portal and manage the CLI's credentials
* [hsulab completion](hsulab_completion.md)	 - Set up shell completion (zsh, bash, fish, PowerShell)
* [hsulab config](hsulab_config.md)	 - Show or change CLI settings
* [hsulab connect](hsulab_connect.md)	 - Reach HsuLab machines through local forwards (HsuLab Connect)
* [hsulab daemon](hsulab_daemon.md)	 - Install and inspect the hsulabd machine service
* [hsulab device](hsulab_device.md)	 - Authorize computers to manage your Connect machines
* [hsulab machine](hsulab_machine.md)	 - Enroll and manage machines running hsulabd (HsuLab Connect)
* [hsulab role](hsulab_role.md)	 - Manage team roles (administrators)
* [hsulab route](hsulab_route.md)	 - Manage Portal app routes (gateway hostnames)
* [hsulab service](hsulab_service.md)	 - Publish a service on this computer through the lab gateway
* [hsulab site](hsulab_site.md)	 - Write and manage website content
* [hsulab ssh](hsulab_ssh.md)	 - SSH to HsuLab machines through HsuLab Connect
* [hsulab token](hsulab_token.md)	 - Manage your API tokens (API 權杖) for scripts and CI
* [hsulab update](hsulab_update.md)	 - Install the latest release of the CLI
* [hsulab user](hsulab_user.md)	 - Manage Portal accounts and roles (administrators)
* [hsulab version](hsulab_version.md)	 - Show the CLI version

