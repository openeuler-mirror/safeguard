# Installing safeguard

## Build Dependencies

Source builds require at least Go, gcc/make, clang/llvm, bpftool, libelf, and zlib. For openEuler/RHEL-based distributions:

```shell
sudo yum install -y git golang make gcc clang llvm bpftool elfutils-devel zlib-devel
```

For Ubuntu/Debian-based distributions:

```shell
sudo apt install -y git golang make gcc clang llvm bpftool libelf-dev zlib1g-dev
```

## Kernel Configuration

safeguard depends on BPF LSM and requires Linux Kernel >= 5.13.0. The following kernel options must be enabled:

```
CONFIG_BPF=y
CONFIG_BPF_SYSCALL=y
CONFIG_BPF_LSM=y
CONFIG_BPF_JIT=y
CONFIG_HAVE_EBPF_JIT=y
CONFIG_BPF_EVENTS=y
CONFIG_DEBUG_INFO_BTF=y
```

Check kernel compile flags via `/proc/config.gz` or `/boot/config-<kernel-version>`.

The active LSM list must include `bpf`. `CONFIG_LSM` supplies the default
list; the `lsm=` boot parameter can override it. Preserve the other LSMs
required by your system when adding `bpf`. For example:

```shell
$ cat /etc/default/grub
...
GRUB_CMDLINE_LINUX="... lsm=lockdown,yama,apparmor,bpf"
...
```

After modification, regenerate the GRUB configuration using your
distribution's instructions. On Debian or Ubuntu, use `sudo update-grub`;
other distributions may use a different command and output path. Reboot,
then verify the active list:

```shell
cat /sys/kernel/security/lsm
```

## Build from Source

```shell
git clone --recursive https://atomgit.com/openeuler/safeguard.git && cd safeguard
make libbpf-static
make build
```

## Verify

```shell
sudo ./build/safeguard --config config/safeguard.yml
```

## RPM Installation

Download the RPM package from the AtomGit release page:

```
https://atomgit.com/openeuler/safeguard/releases
```

```shell
yum install ./safeguard-*.rpm
sudo safeguard --config /etc/safeguard/safeguard.yml
```

## Vagrant Development Environment

For development and testing, use the provided Vagrant configuration:

```shell
git clone --recursive https://atomgit.com/openeuler/safeguard.git && cd safeguard
vagrant up && vagrant reload
vagrant ssh
```

Inside the VM, build and test:

```shell
cd /vagrant
make libbpf-static
make build
make test
```
