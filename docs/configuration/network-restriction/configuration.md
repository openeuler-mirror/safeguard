# Current configuration options

| Config | Type | Description |
|:------:|:----|:-----------:|
| `enable` | Enum with the following possible values: `true`, `false` | Whether to enable network restrictions. Default is `false`. |
| `mode` | Enum with the following possible values: `monitor`, `block` | If `monitor` is specified, events are only logged. If `block` is specified, network access is blocked. |
| `target` | Enum with the following possible values: `host`, `container` | `container` applies to processes outside host PID 1's mount namespace. |
| `cidr` | List containing the following sub-keys:<br><li>`allow: [cidr list]`</li><li>`deny: [cidr list]`</li>| Allow or Deny CIDRs. |
| `domain` | List containing the following sub-keys:<br><li>`allow: [domain list]`</li><li>`deny: [domain list]`</li>| Allow or Deny Domains. |
| `command` | List containing the following sub-keys:<br><li>`allow: [command list]`</li><li>`deny: [command list]`</li>| Allow or Deny commands. |
| `uid` | List containing the following sub-keys:<br><li>`allow: [uid list]`</li><li>`deny: [uid list]`</li>| Allow or Deny uids. |
| `gid` | List containing the following sub-keys:<br><li>`allow: [gid list]`</li><li>`deny: [gid list]`</li>| Allow or Deny gids. |

Set `enable: true` before applying the policy. If `enable` is omitted, safeguard keeps the network restriction module disabled even when `mode`, `cidr`, `domain`, `command`, `uid`, or `gid` are configured.

```yaml
network:
  enable: true
  mode: block
  target: host
```

!!! warning

    Mount namespaces are a heuristic and do not identify containers. A host
    service in a different mount namespace is also in scope; a container sharing
    the host mount namespace is outside it. Startup requires access to host
    PID 1's PID and mount namespaces. If the LSM cannot read the current mount
    namespace, the operation is allowed rather than blocked.

## CIDR Rules

CIDR rules control network access based on IP address ranges. Both IPv4 and IPv6 CIDRs are supported.

- `allow`: Connections matching these CIDRs are permitted
- `deny`: Connections matching these CIDRs are blocked

When `mode` is `block`, connections denied by the policy are blocked.
In `monitor` mode they are allowed and reported when event delivery succeeds;
connections permitted by the policy do not generate these denial events.

```yaml
network:
  enable: true
  mode: block
  target: host
  cidr:
    allow: ['0.0.0.0/0']
    deny:
      - 169.254.169.254/32
      - 10.0.0.0/8
```

## Domain Rules

Domain rules control network access based on domain names. Requires DNS proxy or periodic name resolution.

```yaml
network:
  enable: true
  mode: block
  target: host
  domain:
    allow:
      - example.com
      - trusted.internal
    deny:
      - malicious.example.com
```

## Command Rules

Command rules control network access based on the executing process command name.

```yaml
network:
  enable: true
  mode: block
  target: host
  command:
    allow:
      - curl
      - wget
    deny:
      - nc
```

## UID/GID Rules

UID and GID rules control network access based on the user or group ID of the process.

```yaml
network:
  enable: true
  mode: block
  target: host
  uid:
    allow: [0, 1000]
    deny: [65534]
  gid:
    allow: [0, 1000]
```

## LSM Hooks

Network restriction uses the following LSM hooks:

- `socket_connect`: Triggered when a network connection is initiated
- `socket_bind`: Triggered when a socket is bound to an address

## Policy Modes

With top-level `policy: whitelist`, an IP address normally needs to match an
allowed CIDR. A matching denied CIDR is still enforced unless an allowed
command, UID, or GID provides an exception; that exception can also allow a
denied address outside the CIDR allow list. A nonempty command, UID, or GID
allow list also restricts that identity dimension.

With `policy: blacklist` (the default), CIDRs are allowed unless denied. An
allowed command, UID, or GID can exempt a denied CIDR. A matching command, UID,
or GID deny rule still denies the operation; a CIDR allow entry does not exempt
those identity deny rules.
