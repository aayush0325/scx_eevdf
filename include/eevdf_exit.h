/* SPDX-License-Identifier: GPL-2.0 */
#ifndef SCX_EEVDF_EXIT_H
#define SCX_EEVDF_EXIT_H

/*
 * Shared between the BPF scheduler and the userspace loader. Keep this layout
 * free of kernel-only types so both sides see identical fields.
 */
struct eevdf_exit_info {
	unsigned long long kind;
	long long exit_code;
	char reason[128];
	char msg[512];
};

#endif /* SCX_EEVDF_EXIT_H */
