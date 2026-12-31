/* SPDX-License-Identifier: GPL-2.0 */
#ifndef SCX_EEVDF_SCX_BPF_H
#define SCX_EEVDF_SCX_BPF_H

#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <asm-generic/errno.h>


#ifndef NULL
#define NULL ((void *)0)
#endif

#ifndef SEC
#define SEC(name) __attribute__((section(name), used))
#endif

#ifndef BPF_PROG
#define BPF_PROG(name, args...) name(args)
#endif

#ifndef BPF_STRUCT_OPS
#define BPF_STRUCT_OPS(name, args...)						\
	SEC("struct_ops/" #name)						\
	BPF_PROG(name, ##args)

#define BPF_STRUCT_OPS_SLEEPABLE(name, args...)					\
	SEC("struct_ops.s/" #name)						\
	BPF_PROG(name, ##args)
#endif

#ifndef SCX_OPS_DEFINE
#define SCX_OPS_DEFINE(__name, ...)						\
	SEC(".struct_ops.link")							\
	struct sched_ext_ops __name = {						\
		__VA_ARGS__,							\
	};
#endif

#ifndef __maybe_unused
#define __maybe_unused __attribute__((unused))
#endif

/* Argument for scx_bpf_dsq_move[_vtime]() inside bpf_for_each(scx_dsq, ...). */
#ifndef BPF_FOR_EACH_ITER
#define BPF_FOR_EACH_ITER (&___it)
#endif

#endif /* SCX_EEVDF_SCX_BPF_H */
