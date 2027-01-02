# SPDX-License-Identifier: GPL-2.0
#
# scx_eevdf build.
#
#   make vmlinux   generate include/vmlinux.h from kernel BTF
#   make           build the BPF scheduler, skeleton, and userspace loader

BPFTOOL ?= bpftool
CLANG ?= clang
CC ?= gcc
OUT ?= build
VMLINUX_BTF ?= /sys/kernel/btf/vmlinux

ARCH ?= $(shell uname -m | sed -e 's/x86_64/x86/' \
			       -e 's/aarch64/arm64/' \
			       -e 's/ppc64le/powerpc/' \
			       -e 's/riscv64/riscv/')
MULTIARCH := $(shell $(CC) -print-multiarch 2>/dev/null)

LIBBPF_CFLAGS := $(shell pkg-config --cflags libbpf 2>/dev/null)
LIBBPF_LIBS := $(shell pkg-config --libs libbpf 2>/dev/null || echo "-lbpf -lelf -lz")

BPF_CFLAGS ?= -O2 -g -Wall -Werror
USER_CFLAGS ?= -O2 -g -Wall -Wextra -Werror

BPF_INCLUDES := -Iinclude -I/usr/include/$(MULTIARCH)
USER_INCLUDES := -I$(OUT) -Iinclude

.PHONY: all clean vmlinux vmlinux.h

all: $(OUT)/scx_eevdf compile_commands.json

# Generate include/vmlinux.h from the running kernel's BTF.
vmlinux: include/vmlinux.h

# Allow `make vmlinux.h` as an alias for `make vmlinux`.
vmlinux.h: vmlinux

$(OUT):
	mkdir -p $(OUT)

include/vmlinux.h: $(VMLINUX_BTF) | include
	$(BPFTOOL) btf dump file $< format c > $@

$(OUT)/scx_eevdf.bpf.o: src/scx_eevdf.bpf.c include/eevdf_scx.bpf.h \
			 include/eevdf_exit.h include/vmlinux.h | $(OUT)
	$(CLANG) -target bpf -D__TARGET_ARCH_$(ARCH) \
		$(BPF_CFLAGS) $(BPF_INCLUDES) $(LIBBPF_CFLAGS) \
		-c $< -o $@

$(OUT)/scx_eevdf.skel.h: $(OUT)/scx_eevdf.bpf.o | $(OUT)
	$(BPFTOOL) gen skeleton $< > $@

$(OUT)/scx_eevdf: src/scx_eevdf.c include/eevdf_exit.h \
		  $(OUT)/scx_eevdf.skel.h | $(OUT)
	$(CC) $(USER_CFLAGS) $(USER_INCLUDES) $(LIBBPF_CFLAGS) \
		$< $(LIBBPF_LIBS) -o $@

# Keep clangd's compilation database in sync with the actual build flags.
compile_commands.json: Makefile include/vmlinux.h $(OUT)/scx_eevdf.skel.h | $(OUT)
	@compat=""; \
	if ! grep -q 'struct sched_ext_ops {' include/vmlinux.h; then \
		compat="-DSCX_EEVDF_COMPAT"; \
	fi; \
	python3 -c 'import json, sys; d, out, clang, arch, compat, bpf_flags, bpf_inc, libbpf_cflags, cc, user_flags, user_inc, libbpf_libs = sys.argv[1:]; bpf = [clang, "-target", "bpf", f"-D__TARGET_ARCH_{arch}"] + compat.split() + bpf_flags.split() + bpf_inc.split() + libbpf_cflags.split() + ["-c", "src/scx_eevdf.bpf.c", "-o", f"{out}/scx_eevdf.bpf.o"]; user = [cc] + user_flags.split() + user_inc.split() + libbpf_cflags.split() + ["src/scx_eevdf.c"] + libbpf_libs.split() + ["-o", f"{out}/scx_eevdf"]; cmds = [{"directory": d, "file": "src/scx_eevdf.bpf.c", "arguments": bpf, "output": f"{out}/scx_eevdf.bpf.o"}, {"directory": d, "file": "src/scx_eevdf.c", "arguments": user, "output": f"{out}/scx_eevdf"}]; open("compile_commands.json", "w").write(json.dumps(cmds, indent=2) + "\n")' \
		"$(CURDIR)" "$(OUT)" "$(CLANG)" "$(ARCH)" "$$compat" \
		"$(BPF_CFLAGS)" "$(BPF_INCLUDES)" "$(LIBBPF_CFLAGS)" \
		"$(CC)" "$(USER_CFLAGS)" "$(USER_INCLUDES)" "$(LIBBPF_LIBS)"

clean:
	rm -f include/vmlinux.h compile_commands.json
	rm -rf $(OUT)
