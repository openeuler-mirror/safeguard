# Build

Run the build from the repository root after installing the dependencies listed in `INSTALL.md` or after entering the Vagrant VM.
`make libbpf-static` prepares the vendored libbpf archive, and `make build` compiles the eBPF objects and the safeguard binary.
Vagrant mounts the repository root at `/vagrant` inside the VM.

```shell
$ vagrant ssh

$ cd /vagrant
$ make libbpf-static
$ make build
```

## Build Targets

The `Makefile` provides the following targets:

| Target | Description |
|--------|-------------|
| `libbpf-static` | Build the vendored libbpf as a static archive (`output/libbpf.a`) |
| `build` | Compile eBPF objects and the Go binary |
| `build-static` | Build the binary with static linking |
| `test/unit` | Run the default Go test set with race detection and CGO flags |
| `test` | Run the Go test set with the `integration` tag, race detection, and CGO flags |
| `clean` | Remove generated eBPF objects, build artifacts, and the output directory |

## Cross-Compilation

The Makefile derives the BPF target architecture from the build host and uses
its C toolchain and kernel BTF. Setting `GOARCH` alone does not provide a
cross-compilation toolchain. Build on the target architecture unless a complete
cross-compilation environment has been prepared and validated.

## Build Output

After a successful build, the generated files include:

- `build/safeguard` — The main binary
- `pkg/bpf/bytecode/*.bpf.o` — Compiled eBPF object files embedded in the binary
- `output/libbpf.a` — Static libbpf archive

## Build Dependencies

The build requires the following tools and libraries:

- Go (the module declares Go 1.17)
- clang/llvm (for compiling BPF programs)
- libelf-dev and zlib1g-dev
- bpftool (for generating `vmlinux.h` from kernel BTF)
- make and gcc

See `INSTALL.md` for detailed installation instructions for each distribution.

# Test

```shell
$ make test
```

For audit package tests that require CGO:

```shell
$ CGO_CFLAGS="-I$(pwd)/output" CGO_LDFLAGS="-lelf -lz $(pwd)/output/libbpf.a" go test ./pkg/audit/...
```
