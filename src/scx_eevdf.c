// SPDX-License-Identifier: GPL-2.0
/*
 * Userspace loader for scx_eevdf.
 */
#include <errno.h>
#include <getopt.h>
#include <libgen.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <linux/types.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "eevdf_exit.h"
#include "scx_eevdf.skel.h"

static volatile sig_atomic_t exit_requested;
static bool verbose;
static const char *prog_name = "scx_eevdf";

static int libbpf_log(enum libbpf_print_level level, const char *format,
		      va_list args)
{
	if (!verbose && level == LIBBPF_DEBUG)
		return 0;
	return vfprintf(stderr, format, args);
}

static void on_signal(int sig)
{
	(void)sig;
	exit_requested = 1;
}

static void usage(FILE *out)
{
	fprintf(out,
		"Usage: %s [OPTIONS]\n"
		"\n"
		"Run the scx_eevdf sched_ext scheduler.\n"
		"\n"
		"Options:\n"
		"  -v, --verbose   Enable verbose libbpf logging\n"
		"  -h, --help      Show this help\n",
		prog_name);
}

int main(int argc, char **argv)
{
	struct scx_eevdf_bpf *skel = NULL;
	struct bpf_link *link = NULL;
	struct bpf_map *ops_map;
	char err_buf[128];
	int opt;
	int err = 0;
	static const struct option long_opts[] = {
		{ "verbose", no_argument, NULL, 'v' },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 },
	};

	prog_name = basename(argv[0]);

	while ((opt = getopt_long(argc, argv, "vh", long_opts, NULL)) != -1) {
		switch (opt) {
		case 'v':
			verbose = true;
			break;
		case 'h':
			usage(stdout);
			return 0;
		default:
			usage(stderr);
			return 1;
		}
	}

	if (optind < argc) {
		fprintf(stderr, "%s: unexpected argument '%s'\n", prog_name,
			argv[optind]);
		return 1;
	}

	if (geteuid() != 0) {
		fprintf(stderr, "%s: must be run as root\n", prog_name);
		return 1;
	}

	libbpf_set_print(libbpf_log);

	skel = scx_eevdf_bpf__open();
	if (!skel) {
		fprintf(stderr, "%s: failed to open BPF skeleton: %s\n",
			prog_name, strerror(errno));
		return 1;
	}

	err = scx_eevdf_bpf__load(skel);
	if (err) {
		libbpf_strerror(err, err_buf, sizeof(err_buf));
		fprintf(stderr,
			"%s: failed to load BPF scheduler (%d: %s)\n"
			"  Check CONFIG_SCHED_CLASS_EXT, BTF, and that libbpf "
			"headers match the running kernel.\n",
			prog_name, err, err_buf);
		goto out;
	}

	ops_map = bpf_object__find_map_by_name(skel->obj, "eevdf_ops");
	if (!ops_map) {
		fprintf(stderr, "%s: struct_ops map 'eevdf_ops' not found\n",
			prog_name);
		err = -ENOENT;
		goto out;
	}

	link = bpf_map__attach_struct_ops(ops_map);
	if (!link) {
		err = errno ? -errno : -EINVAL;
		fprintf(stderr,
			"%s: failed to attach sched_ext scheduler (%d: %s)\n"
			"  Is another sched_ext scheduler already running?\n",
			prog_name, err, strerror(-err));
		goto out;
	}

	if (signal(SIGINT, on_signal) == SIG_ERR ||
	    signal(SIGTERM, on_signal) == SIG_ERR) {
		err = -errno;
		fprintf(stderr, "%s: failed to install signal handlers: %s\n",
			prog_name, strerror(-err));
		goto out;
	}

	printf("%s: scheduler attached; press Ctrl-C to detach\n", prog_name);
	fflush(stdout);

	while (!exit_requested && skel->bss->uei.kind == 0)
		sleep(1);

	if (skel->bss->uei.kind != 0) {
		fprintf(stderr,
			"%s: scheduler exited: kind=%llu exit_code=%lld reason=%s msg=%s\n",
			prog_name,
			(unsigned long long)skel->bss->uei.kind,
			(long long)skel->bss->uei.exit_code,
			skel->bss->uei.reason[0] ? skel->bss->uei.reason : "-",
			skel->bss->uei.msg[0] ? skel->bss->uei.msg : "-");
		err = 1;
	}

out:
	if (link)
		bpf_link__destroy(link);
	if (skel)
		scx_eevdf_bpf__destroy(skel);
	return err ? 1 : 0;
}
