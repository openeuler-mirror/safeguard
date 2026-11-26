# 安装 safeguard

## 编译工具

源码构建至少需要 Go、gcc/make、clang/llvm、bpftool、libelf 和 zlib。openEuler/RHEL 系发行版可参考：

```shell
sudo yum install -y git golang make gcc clang llvm bpftool elfutils-devel zlib-devel
```

## 内核配置

safeguard 依赖 BPF LSM，建议使用 Linux Kernel >= 5.13.0。内核编译时必须开启以下内核选项：

```shell
CONFIG_BPF=y
CONFIG_BPF_SYSCALL=y
CONFIG_BPF_LSM=y
CONFIG_BPF_JIT=y
CONFIG_HAVE_EBPF_JIT=y
CONFIG_BPF_EVENTS=y
CONFIG_DEBUG_INFO_BTF=y
```

内核编译标志可以通过查看 `/proc/config.gz` 或 `/boot/config-<kernel-version>` 来检查。

运行时 LSM 列表必须包含 `bpf`。`CONFIG_LSM` 提供默认列表，`lsm=`
引导参数可以覆盖它；添加 `bpf` 时请保留系统所需的其他 LSM。例如：

```shell
$ cat /etc/default/grub
...
GRUB_CMDLINE_LINUX="... lsm=lockdown,yama,apparmor,bpf"
...
```

修改后按发行版说明重新生成 GRUB 配置。Debian 或 Ubuntu 可执行
`sudo update-grub`；其他发行版使用的命令及输出路径可能不同。
重启后检查实际启用的 LSM：

```shell
cat /sys/kernel/security/lsm
```
