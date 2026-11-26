# Current configuration options

Linux Kernel >= 5.13 is required to use this option.

| Config | Type | Description |
|:------:|:----|:-----------:|
| `enable` | Enum with the following possible values: `true`, `false` | Whether to enable process restrictions. Default is `false`. |
| `mode` | Enum with the following possible values: `monitor`, `block` | If `monitor` is specified, process execution events are only logged. If `block` is specified, matching process execution is blocked. |
| `target` | Enum with the following possible values: `host`, `container` | `container` applies to processes outside PID 1's mount namespace. |
| `allow` | A list of allowed process names | Used when the global `policy` is `whitelist`. |

Set `enable: true` before applying the policy. If `enable` is omitted, safeguard keeps the process restriction module disabled even when `mode`, `target`, or `allow` are configured.
Entries in `allow` are process names, not paths; values containing `/` are rejected.
Use `monitor` mode first when validating a new process policy, then switch to `block` after the allowed process list is confirmed.

```yaml
policy: whitelist
process:
  enable: true
  mode: block
  target: host
  allow:
    - bash
    - sh
```

!!! warning

    Process blocking currently works as a whitelist policy. If the global `policy` is not `whitelist`, the process LSM program allows execution.

    `container` uses mount namespaces as a heuristic, not a container identity.
    Startup requires access to host PID 1's PID and mount namespaces; a failed
    namespace read in the LSM allows the execution rather than blocking it.

## Policy Modes

### Blacklist Mode (Default)

In blacklist mode, process execution is allowed by default. The current process restriction does not define a process `deny` list.

### Whitelist Mode

In whitelist mode, process execution is denied by default. The `allow` list
contains executable names, such as `bash` or `python3`.

The LSM extracts the executable name from the full execution path before
matching it against `allow`. For example, `/opt/application/bin/worker` is
matched as `worker`, even when the directory path is long.

A script executed directly via its shebang is checked by the script's name.
When an interpreter is invoked explicitly, for example `sh script.sh`, the
process rule checks the interpreter name instead; the script argument is not
independently checked by the process execution rule. Apply file access rules
separately if the interpreter's access to script files must be restricted.

!!! warning

    Matching uses at most the first 15 bytes of the executable name. Different
    names sharing those bytes use the same whitelist entry. `allow` entries
    must be 1–15 bytes long and cannot contain `/` or a NUL byte.

    If the execution path cannot be read or its name cannot be extracted,
    `monitor` mode permits execution and `block` denies it. An audit event is
    emitted when ring-buffer space is available. Validate the policy in
    monitor mode before enabling block mode.

## Configuration Map Structure

The process restriction uses BPF maps to store configuration:

| Offset | Size | Field | Description |
|--------|------|-------|-------------|
| 0-4 | 4 bytes | mode | Monitor(0) or Block(1) mode |
| 4-8 | 4 bytes | target | Host(0) or Container(1) |
| 8-12 | 4 bytes | policy | Blacklist(0) or Whitelist(1) |

## LSM Hooks

Process restriction uses the following LSM hooks:

- `bprm_check_security`: Triggered before a new executable is committed.

The process audit path also attaches `sched_process_fork` and `sched_process_exec` tracepoints for event collection.
