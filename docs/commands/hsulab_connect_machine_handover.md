## hsulab connect machine handover

Hand a machine to another person or to the lab

### Synopsis

Change who controls a machine. --to names a Portal username, or lab for the laboratory (its current
administrators then sign it). The previous owner stays as a member (keep, the default with --yes) or loses
every access (remove).

A lab target is signed and applied at once with this computer's device key. A person must accept first:
they run hsulab connect machine handover accept <id> on their own computer, and then a current signer runs
hsulab connect machine handover complete <id>. Anyone who proposed or signs can cancel an open change.

Without a machine, the command lists the changes waiting for you and the open changes on your machines.

```
hsulab connect machine handover [<machine>] [--to <username>|lab] [--previous-owner keep|remove] [flags]
```

### Examples

```
  hsulab connect machine handover pve --to lab
  hsulab connect machine handover gpu-01 --to ada --previous-owner keep
  hsulab connect machine handover list
  hsulab connect machine handover accept 7d1f4c52
```

### Options

```
  -h, --help[=true|false]       help for handover
      --previous-owner string   the previous owner: keep (stays a member) or remove (loses access)
      --to string               the new owner: a Portal username, or lab
  -y, --yes[=true|false]        do not ask before proposing or signing
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect machine](hsulab_connect_machine.md)	 - Enroll and manage machines running hsulabd
* [hsulab connect machine handover accept](hsulab_connect_machine_handover_accept.md)	 - Accept a machine offered to you
* [hsulab connect machine handover cancel](hsulab_connect_machine_handover_cancel.md)	 - Cancel an open handover
* [hsulab connect machine handover complete](hsulab_connect_machine_handover_complete.md)	 - Sign and apply a handover the new owner has accepted
* [hsulab connect machine handover decline](hsulab_connect_machine_handover_decline.md)	 - Decline a machine offered to you
* [hsulab connect machine handover list](hsulab_connect_machine_handover_list.md)	 - List handovers waiting for you and open ones on your machines

