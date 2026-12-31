# scx_eevdf

EEVDF scheduler scaffolding implemented in C with Linux `sched_ext`.

## Files

- `src/scx_eevdf.bpf.c` — BPF scheduler
- `src/scx_eevdf.c` — userspace loader
- `include/eevdf_scx.bpf.h` — sched_ext BPF macros and kfunc declarations
- `include/eevdf_exit.h` — shared BPF/userspace exit-info structure
- `include/vmlinux.h` — generated kernel BTF header
- `Makefile` — build rules
- `compile_commands.json` — clangd compilation database

## Build

```sh
make vmlinux    # generate include/vmlinux.h from kernel BTF
make            # build BPF object, skeleton, and userspace loader
```

Outputs:

```text
include/vmlinux.h
build/scx_eevdf.bpf.o
build/scx_eevdf.skel.h
build/scx_eevdf
```

For a different kernel, pass its BTF/vmlinux file:

```sh
make vmlinux VMLINUX_BTF=/path/to/vmlinux
```
