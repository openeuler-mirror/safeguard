# Quick Start

## Write a local quickstart configuration

```yaml
# quickstart.yaml
network:
  enable: true
  mode: block
  target: host
  cidr:
    deny:
      - 169.254.169.254/32
files:
  enable: true
  mode: block
  target: host
  allow:
    - '/'
  deny:
    - '/tmp/safeguard-demo/secret'
log:
  format: json
```

This configuration file sets the following limits:

- Block connections to `169.254.169.254`
- Block access to `/tmp/safeguard-demo/secret`

For more information for configurations, see [Network Restriction](../configuration/network-restriction/configuration.md).

## Run from Source

Clone the repository and enter the development environment:

```shell
$ git clone --recursive https://atomgit.com/openeuler/safeguard.git && cd safeguard
$ vagrant up && vagrant reload
$ vagrant ssh
```

Build safeguard inside the environment:

```shell
$ make libbpf-static
$ make build
```

Create the demonstration file before starting safeguard, then run it with the
local configuration file created above:

```shell
$ mkdir -p /tmp/safeguard-demo
$ printf 'demo\n' > /tmp/safeguard-demo/secret
$ sudo ./build/safeguard --config quickstart.yaml
```

Use `config/safeguard.yml` when you want to start from the repository default sample:

```shell
$ sudo ./build/safeguard --config config/safeguard.yml
```

## Verify It Works

With safeguard running in the foreground, use another shell to test the file
access restriction:

```shell
# This should be blocked
$ cat /tmp/safeguard-demo/secret
cat: /tmp/safeguard-demo/secret: Operation not permitted

# Check the foreground safeguard logs for the denial event.
```
