## hsulab machine handover

Hand a machine to another person or to the lab

### Synopsis

Change who controls a machine. --to names a Portal username, or lab for the laboratory (its current
administrators then sign it). The previous owner stays as a member (keep, the default with --yes) or loses
every access (remove).

A lab target is signed and applied at once with this computer's device key. A person must accept first:
they run hsulab machine handover accept <id> on their own computer, and then a current signer runs
hsulab machine handover complete <id>. Anyone who proposed or signs can cancel an open change.

Without a machine, the command lists the changes waiting for you and the open changes on your machines.

```
hsulab machine handover [<machine>] [--to <username>|lab] [--previous-owner keep|remove] [flags]
```

### Examples

```
  hsulab machine handover pve --to lab
  hsulab machine handover gpu-01 --to ada --previous-owner keep
  hsulab machine handover list
  hsulab machine handover accept 7d1f4c52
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

* [hsulab machine](hsulab_machine.md)	 - Enroll and manage machines running hsulabd (HsuLab Connect)
* [hsulab machine handover accept](hsulab_machine_handover_accept.md)	 - Accept a machine offered to you
* [hsulab machine handover cancel](hsulab_machine_handover_cancel.md)	 - Cancel an open handover
* [hsulab machine handover complete](hsulab_machine_handover_complete.md)	 - Sign and apply a handover the new owner has accepted
* [hsulab machine handover decline](hsulab_machine_handover_decline.md)	 - Decline a machine offered to you
* [hsulab machine handover list](hsulab_machine_handover_list.md)	 - List handovers waiting for you and open ones on your machines

