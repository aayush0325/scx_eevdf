/* SPDX-License-Identifier: GPL-2.0 */
/*
 * scx_eevdf - an EEVDF sched_ext scheduler.
 *
 * Each task tracks weighted virtual runtime, virtual deadline, requested
 * slice, clamped lag, and cached weight. Eligible tasks are ordered by
 * virtual deadline; ineligible tasks wait in a second DSQ ordered by
 * virtual runtime until avg_vruntime advances enough to promote them.
 *
 * Kernel references (Linux v6.18, Bootlin Elixir):
 *
 * sched_ext documentation:
 * https://elixir.bootlin.com/linux/v6.18/source/Documentation/scheduler/sched-ext.rst
 *
 * struct sched_ext_ops definition:
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext_internal.h#L267
 *
 * sched_ext core (callback call sites and kfunc implementations):
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c
 *
 * EEVDF documentation:
 * https://elixir.bootlin.com/linux/v6.18/source/Documentation/scheduler/sched-eevdf.rst
 *
 * Fair-class EEVDF implementation:
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/fair.c
 *
 * Per-entity EEVDF state (struct sched_entity):
 * https://elixir.bootlin.com/linux/v6.18/source/include/linux/sched.h#L570
 *
 * Per-runqueue average virtual runtime state (struct cfs_rq):
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/sched.h#L675
 */
#include "eevdf_scx.bpf.h"

#include "eevdf_exit.h"

char _license[] SEC("license") = "GPL";

/*
 * Custom DSQ IDs. Built-in DSQs are FIFO, so EEVDF creates its own queues:
 *
 * - EEVDF_DSQ_ELIGIBLE:   ordered by virtual deadline
 * - EEVDF_DSQ_INELIGIBLE: ordered by virtual runtime (eligibility time)
 *
 * Each custom DSQ has a FIFO list plus an RB-tree priority queue ordered by
 * p->scx.dsq_vtime (struct scx_dispatch_q):
 * https://elixir.bootlin.com/linux/v6.18/source/include/linux/sched/ext.h#L59
 *
 * vtime insertion and comparison:
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c#L5468
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c#L886
 */
#define EEVDF_DSQ_ELIGIBLE	0
#define EEVDF_DSQ_INELIGIBLE	1

/*
 * Exit details copied from the kernel into BPF global memory so the
 * userspace loader can report why the scheduler was unloaded.
 */
struct eevdf_exit_info uei;

#define EEVDF_WEIGHT_DFL	1024U

/*
 * Scheduler-wide weighted average virtual runtime:
 *
 *   V = sum(w_i * v_i) / sum(w_i)
 *
 * Only runnable tasks currently in the scheduler's runnable set contribute.
 * Updates race between CPUs; the accounting is best-effort, matching the
 * tolerance of the rest of the scheduling path.
 *
 * Fair-class equivalent:
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/fair.c#L654
 * and its cfs_rq storage:
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/sched.h#L682
 */
static u64 avg_vruntime;
static u64 sum_w_vruntime;
static u64 sum_weight;

/*
 * Convert wall-clock nanoseconds into weight-scaled virtual time:
 *   delta_vruntime = delta_exec * NICE_0_LOAD / weight
 *
 * Fair-class equivalent (calc_delta_fair):
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/fair.c#L290
 */
static __always_inline u64 scale_by_weight(u64 ns, u32 weight)
{
	u64 w = weight ? weight : EEVDF_WEIGHT_DFL;

	return ns * EEVDF_WEIGHT_DFL / w;
}

enum eevdf_task_flags {
	EEVDF_TASK_IN_AVG	= 1U << 0,	/* contributes to weighted average */
};

/*
 * BPF-side analogue of fair-class struct sched_entity EEVDF fields
 * (vruntime, deadline, slice, vlag):
 * https://elixir.bootlin.com/linux/v6.18/source/include/linux/sched.h#L570
 */
struct task_ctx {
	/* Weighted virtual runtime v_i. */
	u64 vruntime;

	/* Virtual deadline d_i = v_i + scale(slice_ns, weight). */
	u64 deadline;

	/* Requested wall-clock slice r_i for the current request. */
	u64 slice_ns;

	/* ktime_ns recorded in ops.running(); used for runtime charging. */
	u64 last_run_ns;

	/* Clamped virtual lag: avg_vruntime - vruntime. */
	s64 lag;

	/* Cached p->scx.weight, fallback 1024 (NICE_0_LOAD). */
	u32 weight;

	/* EEVDF_TASK_* flags. */
	u32 flags;
};

/*
 * True when the task has non-negative lag (vruntime <= V) and may be
 * scheduled.
 *
 * Fair-class equivalents (vruntime_eligible / entity_eligible):
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/fair.c#L722
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/fair.c#L738
 */
static __always_inline bool eevdf_eligible(const struct task_ctx *tc)
{
	return tc->vruntime <= avg_vruntime;
}

/* Recompute V from the current weighted sums. */
static __always_inline void recalc_avg_vruntime(void)
{
	u64 weight = sum_weight;

	if (!weight) {
		/* No runnable tasks: keep the last virtual-time horizon. */
		return;
	}

	avg_vruntime = sum_w_vruntime / weight;
}

/* Add a newly runnable task to the weighted-average runnable set. */
static __always_inline void avg_add_task(struct task_ctx *tc)
{
	u64 weight;

	if (tc->flags & EEVDF_TASK_IN_AVG)
		return;

	weight = tc->weight ? tc->weight : EEVDF_WEIGHT_DFL;
	tc->flags |= EEVDF_TASK_IN_AVG;

	__sync_fetch_and_add(&sum_weight, weight);
	__sync_fetch_and_add(&sum_w_vruntime, tc->vruntime * weight);
	recalc_avg_vruntime();
}

/* Remove a task that is going to sleep or leaving sched_ext. */
static __always_inline void avg_remove_task(struct task_ctx *tc)
{
	u64 weight;

	if (!(tc->flags & EEVDF_TASK_IN_AVG))
		return;

	weight = tc->weight ? tc->weight : EEVDF_WEIGHT_DFL;
	tc->flags &= ~EEVDF_TASK_IN_AVG;

	__sync_fetch_and_add(&sum_weight, -weight);
	__sync_fetch_and_add(&sum_w_vruntime, -(tc->vruntime * weight));
	recalc_avg_vruntime();
}

/* Replace a task's weighted vruntime contribution after charging it. */
static __always_inline void avg_update_task(struct task_ctx *tc,
					    u64 old_vruntime)
{
	u64 weight;

	if (!(tc->flags & EEVDF_TASK_IN_AVG) ||
	    old_vruntime == tc->vruntime)
		return;

	weight = tc->weight ? tc->weight : EEVDF_WEIGHT_DFL;
	__sync_fetch_and_add(&sum_w_vruntime,
			     (tc->vruntime - old_vruntime) * weight);
	recalc_avg_vruntime();
}

/*
 * Clamp lag to one scaled default slice to avoid unbounded credit/debt.
 *
 * Fair-class lag handling (update_entity_lag):
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/fair.c#L693
 */
static __always_inline s64 clamp_lag(const struct task_ctx *tc, s64 lag)
{
	s64 limit = (s64)scale_by_weight(SCX_SLICE_DFL, tc->weight);

	if (lag > limit)
		return limit;
	if (lag < -limit)
		return -limit;
	return lag;
}

/*
 * Place a waking task relative to the current average virtual runtime:
 *
 *   vruntime = V - lag
 *
 * The clamped lag preserves fairness credit/debt accumulated before sleep.
 *
 * Fair-class equivalent (place_entity):
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/fair.c#L5125
 */
static __always_inline void place_wakeup(struct task_ctx *tc)
{
	s64 lag = clamp_lag(tc, tc->lag);

	if (lag >= 0) {
		u64 credit = (u64)lag;

		tc->vruntime = avg_vruntime >= credit ?
			       avg_vruntime - credit : 0;
	} else {
		tc->vruntime = avg_vruntime + (u64)(-lag);
	}

	tc->lag = lag;
}

/*
 * Start a fresh default-sized request from the current vruntime:
 *   deadline = vruntime + slice / weight
 *
 * Fair-class equivalent (update_deadline):
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/fair.c#L1041
 */
static __always_inline void start_new_request(struct task_ctx *tc)
{
	tc->slice_ns = SCX_SLICE_DFL;
	tc->deadline = tc->vruntime +
		       scale_by_weight(tc->slice_ns, tc->weight);
}

/*
 * Per-task storage for EEVDF scheduling state.
 *
 * Task storage requires BPF_F_NO_PREALLOC. Entries are allocated on demand by
 * bpf_task_storage_get() and released when the task exits.
 */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int); // Key is task_struct pointer
	__type(value, struct task_ctx); // Value is the task's EEVDF scheduling context
} task_ctxs SEC(".maps");

/*
 * Called once when the scheduler is initialized.
 *
 * It creates the scheduler's deadline-ordered custom DSQs.
 *
 * ops.init call site in the kernel:
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c#L4625
 *
 * scx_bpf_create_dsq / scx_bpf_destroy_dsq kfuncs:
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c#L5884
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c#L6061
 */
s32 BPF_STRUCT_OPS_SLEEPABLE(eevdf_init)
{
	s32 err;

	/*
	 * Create the DSQ for eligible tasks. 
	 *
	 * node == -1 means the DSQ is not bound to a specific NUMA node. 
	 * Both DSQs are custom, so scx_eevdf controls their ordering.
	 */
	err = scx_bpf_create_dsq(EEVDF_DSQ_ELIGIBLE, -1);

	/*
	 * If there's an error creating the eligible DSQ, return the error code.
	 */
	if (err)
		return err;

	/*
	 * Create the DSQ for ineligible tasks.
	 */
	err = scx_bpf_create_dsq(EEVDF_DSQ_INELIGIBLE, -1);
	if (err) {
		/*
		 * If there's an error creating the ineligible DSQ, destroy the eligible DSQ and return the error code.
		 */
		scx_bpf_destroy_dsq(EEVDF_DSQ_ELIGIBLE);
		return err;
	}

	return 0;
}

/*
 * Called once when the scheduler is being detached or disabled.
 *
 * Custom DSQs do not need to be destroyed here: sched_ext tears down all
 * remaining DSQs when it frees the scheduler (scx_sched_free_rcu_work):
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c#L3502
 *
 * We only copy the exit details into BPF global memory for the userspace
 * loader to read.
 *
 * ops.exit call site:
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c#L4026
 */
void BPF_STRUCT_OPS(eevdf_exit, struct scx_exit_info *ei)
{
	uei.kind = ei->kind;
	uei.exit_code = ei->exit_code;
	bpf_probe_read_kernel_str(uei.reason, sizeof(uei.reason), ei->reason);
	bpf_probe_read_kernel_str(uei.msg, sizeof(uei.msg), ei->msg);
}

/*
 * Called once for each task when it is initialized. This is the first
 * opportunity to allocate per-task storage and initialize the task's EEVDF
 * scheduling state.
 *
 * ops.init_task call site (scx_init_task):
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c#L2777
 */
s32 BPF_STRUCT_OPS(eevdf_init_task, struct task_struct *p,
		   struct scx_init_task_args *args)
{
	struct task_ctx *tc;

	(void)args;

	/*
	 * Allocate zeroed task storage and attach it to @p for the lifetime
	 * of the task. If this fails, scheduler initialization is aborted.
	 */
	tc = bpf_task_storage_get(&task_ctxs, p, 0,
				  BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!tc)
		return -ENOMEM;

	tc->vruntime = 0;
	tc->deadline = 0;
	tc->slice_ns = 0;
	tc->last_run_ns = 0;
	tc->lag = 0;

	/*
	 * The real weight is assigned by sched_ext before ops.enable(), so
	 * use the nice-0 reference weight here and refresh it in enable().
	 */
	tc->weight = EEVDF_WEIGHT_DFL;

	return 0;
}

/*
 * Called when a task enters the sched_ext scheduling class.
 *
 * Per-task storage was already allocated in eevdf_init_task(). Here we
 * refresh the cached weight, which sched_ext sets before calling enable(),
 * and initialize the task's first EEVDF request.
 *
 * ops.enable call site (scx_enable_task):
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c#L2837
 */
void BPF_STRUCT_OPS(eevdf_enable, struct task_struct *p)
{
	struct task_ctx *tc;
	u64 weight;

	/* Storage is owned by init_task(); never allocate it from this path. */
	tc = bpf_task_storage_get(&task_ctxs, p, 0, 0);
	if (!tc)
		return;

	/* p->scx.weight is valid now; keep the nice-0 weight as a fallback. */
	weight = p->scx.weight ? p->scx.weight : EEVDF_WEIGHT_DFL;
	tc->weight = (u32)weight;
	tc->flags = 0;

	/*
	 * A newly enabled task starts with zero lag at the current average
	 * virtual runtime instead of at an artificial zero.
	 */
	tc->vruntime = avg_vruntime;
	tc->lag = 0;
	tc->last_run_ns = 0;

	/* Start with the default slice and its weight-scaled deadline. */
	start_new_request(tc);
}

/*
 * Called when a task leaves the sched_ext scheduling class, either because
 * its policy changed or because the scheduler is being disabled.
 *
 * sched_ext has already dequeued the task and moved it off sched_ext by this
 * point. Task storage itself must NOT be freed here: it belongs to the task
 * and is released automatically when the task exits. Only reset the EEVDF
 * state for this attachment so a future enable() starts from a clean request.
 *
 * ops.disable call site (scx_disable_task):
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c#L2854
 */
void BPF_STRUCT_OPS(eevdf_disable, struct task_struct *p)
{
	struct task_ctx *tc;

	tc = bpf_task_storage_get(&task_ctxs, p, 0, 0);
	if (!tc)
		return;

	/* Stop contributing virtual time if the task was still runnable. */
	avg_remove_task(tc);

	tc->vruntime = 0;
	tc->deadline = 0;
	tc->slice_ns = 0;
	tc->last_run_ns = 0;
	tc->lag = 0;
	tc->weight = EEVDF_WEIGHT_DFL;
	tc->flags = 0;
}

/*
 * Called when the task's weight changes (nice value or cgroup weight).
 * Update its weighted-average contribution if it is currently runnable.
 *
 * ops.set_weight call sites:
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c#L2841
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c#L2996
 */
void BPF_STRUCT_OPS(eevdf_set_weight, struct task_struct *p, u32 weight)
{
	struct task_ctx *tc;
	s64 old_weight;
	s64 new_weight;

	tc = bpf_task_storage_get(&task_ctxs, p, 0, 0);
	if (!tc)
		return;

	new_weight = weight ? weight : EEVDF_WEIGHT_DFL;
	old_weight = tc->weight ? tc->weight : EEVDF_WEIGHT_DFL;
	if (new_weight == old_weight)
		return;

	if (tc->flags & EEVDF_TASK_IN_AVG) {
		__sync_fetch_and_add(&sum_weight,
				     (u64)(new_weight - old_weight));
		__sync_fetch_and_add(&sum_w_vruntime,
				     tc->vruntime *
				     (u64)(new_weight - old_weight));
		recalc_avg_vruntime();
	}

	tc->weight = (u32)new_weight;
}

/*
 * Called when a task wakes up to choose a CPU for it. The returned CPU is a
 * hint; the task can still be migrated before it actually runs.
 *
 * We first use the default sched_ext selector, which handles affinity and
 * topology. If it finds an idle CPU, insert the task directly into that CPU's
 * local DSQ. This is a fast path: sched_ext will then skip ops.enqueue() for
 * this wakeup.
 *
 * If no idle CPU is found, simply return the chosen CPU and let ops.enqueue()
 * place the task into the EEVDF deadline-ordered DSQ.
 *
 * ops.select_cpu call site (select_task_rq_scx):
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c#L2512
 *
 * scx_bpf_select_cpu_dfl implementation:
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext_idle.c#L977
 */
s32 BPF_STRUCT_OPS(eevdf_select_cpu, struct task_struct *p, s32 prev_cpu,
		   u64 wake_flags)
{
	struct task_ctx *tc;
	bool is_idle = false;
	s32 cpu;

	/* Default selection: affinity, cache topology, and idle CPU search. */
	cpu = scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);

	/* Busy CPU: defer placement to eevdf_enqueue(). */
	if (!is_idle)
		return cpu;

	/* Task state was allocated by eevdf_init_task() and set up by enable(). */
	tc = bpf_task_storage_get(&task_ctxs, p, 0, 0);
	if (!tc)
		return cpu;

	/*
	 * This is a wakeup: place the task relative to the current average
	 * using its lag, start a fresh request, and include it in the runnable
	 * weighted average before direct insertion.
	 */
	place_wakeup(tc);
	start_new_request(tc);
	avg_add_task(tc);

	/*
	 * Direct insertion into the selected CPU's local DSQ. enq_flags is 0
	 * because this is a local wakeup fast path, not a custom DSQ enqueue.
	 */
	scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, tc->slice_ns, 0);

	return cpu;
}

/*
 * Called when a runnable task needs to be placed in a dispatch queue.
 *
 * This is the writer side of the scheduling path: enqueue() only inserts the
 * task into the correct custom DSQ. Choosing which task to run and moving it
 * to a CPU's local DSQ happens later in eevdf_dispatch().
 *
 * ops.enqueue call site (scx_do_enqueue_task):
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c#L1271
 *
 * Fair-class analogue (enqueue_entity):
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/fair.c#L5239
 */
void BPF_STRUCT_OPS(eevdf_enqueue, struct task_struct *p, u64 enq_flags)
{
	struct task_ctx *tc;

	tc = bpf_task_storage_get(&task_ctxs, p, 0, 0);
	if (!tc) {
		/*
		 * init_task() should have allocated this storage. Never drop a
		 * runnable task: fall back to the local DSQ so it can still run.
		 */
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, SCX_SLICE_DFL, enq_flags);
		return;
	}

	if (enq_flags & SCX_ENQ_WAKEUP) {
		/*
		 * Wakeup: position the task by lag relative to V, then start
		 * a fresh slice request at that virtual runtime.
		 */
		place_wakeup(tc);
		start_new_request(tc);
	} else if (!tc->slice_ns || !tc->deadline ||
		   tc->vruntime >= tc->deadline) {
		/*
		 * Re-enqueue after preemption or slice expiry: only create a
		 * new request if the previous one was consumed.
		 */
		start_new_request(tc);
	}

	/* Make sure this runnable task contributes to avg_vruntime. */
	avg_add_task(tc);

	if (eevdf_eligible(tc)) {
		/*
		 * Eligible task: order by virtual deadline so the earliest
		 * deadline sits at the front of the eligible DSQ.
		 */
		scx_bpf_dsq_insert_vtime(p, EEVDF_DSQ_ELIGIBLE,
					 tc->slice_ns, tc->deadline, enq_flags);
	} else {
		/*
		 * Ineligible task: it must wait until avg_vruntime advances
		 * past its vruntime. Order by vruntime so the earliest task to
		 * become eligible can be promoted first by dispatch().
		 */
		scx_bpf_dsq_insert_vtime(p, EEVDF_DSQ_INELIGIBLE,
					 tc->slice_ns, tc->vruntime, enq_flags);
	}
}

/*
 * Called when the current CPU needs a task after its local and global DSQs
 * were checked, and the previous task is not being kept runnable.
 *
 * The ineligible DSQ is ordered by vruntime, so the task at the front is the
 * first one that can become eligible as avg_vruntime advances. Promote all
 * tasks at the front whose vruntime <= avg_vruntime into the eligible DSQ,
 * ordered by virtual deadline, then move the earliest deadline to this CPU's
 * local DSQ.
 *
 * ops.dispatch call site (balance_one):
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c#L2108
 *
 * DSQ move/iterate kfuncs:
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c#L5653
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c#L5776
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c#L6082
 *
 * Fair-class selection analogue (pick_eevdf):
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/fair.c#L1005
 */
void BPF_STRUCT_OPS(eevdf_dispatch, s32 cpu, struct task_struct *prev)
{
	struct task_struct *p;
	struct task_ctx *tc;

	(void)cpu;
	(void)prev;

	/* Promote newly eligible tasks from the waiting DSQ. */
	bpf_for_each(scx_dsq, p, EEVDF_DSQ_INELIGIBLE, 0) {
		tc = bpf_task_storage_get(&task_ctxs, p, 0, 0);
		if (!tc) {
			/* Never strand a task without state. */
			break;
		}

		/*
		 * The waiting DSQ is vruntime-ordered. If the first task is
		 * still ineligible, every task behind it is also ineligible.
		 */
		if (!eevdf_eligible(tc))
			break;

		/* Preserve the request and order the target DSQ by deadline. */
		scx_bpf_dsq_move_set_slice(BPF_FOR_EACH_ITER, tc->slice_ns);
		scx_bpf_dsq_move_set_vtime(BPF_FOR_EACH_ITER, tc->deadline);
		scx_bpf_dsq_move_vtime(BPF_FOR_EACH_ITER, p,
				       EEVDF_DSQ_ELIGIBLE, 0);
	}

	/*
	 * The eligible DSQ is ordered by virtual deadline. Move its earliest
	 * task into this CPU's local DSQ for execution.
	 */
	scx_bpf_dsq_move_to_local(EEVDF_DSQ_ELIGIBLE);
}

/*
 * Called when @p is selected to start (or resume) running on a CPU.
 *
 * Record the starting timestamp; stopping() uses it to measure how much
 * wall-clock runtime the task actually consumed.
 *
 * ops.running call site (set_next_task_scx):
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c#L2236
 *
 * Fair-class runtime accounting (update_curr):
 * https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/fair.c#L1207
 */
void BPF_STRUCT_OPS(eevdf_running, struct task_struct *p)
{
	struct task_ctx *tc;

	tc = bpf_task_storage_get(&task_ctxs, p, 0, 0);
	if (!tc)
		return;

	/* A running task is runnable; make sure it is in the average. */
	avg_add_task(tc);
	tc->last_run_ns = bpf_ktime_get_ns();
}

/*
 * Called when @p stops running.
 *
 * runnable == true:  the task remains runnable (preemption/slice expiry).
 * runnable == false: the task is sleeping/dequeued.
 *
 * Charge the elapsed wall-clock runtime into weighted virtual runtime,
 * refresh its contribution to avg_vruntime, update lag, and mark the current
 * request exhausted if it was consumed.
 *
 * ops.stopping call sites:
 * - runnable == false (dequeue_task_scx, task sleeping):
 *   https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c#L1455
 * - runnable == true (put_prev_task_scx, task still runnable):
 *   https://elixir.bootlin.com/linux/v6.18/source/kernel/sched/ext.c#L2329
 */
void BPF_STRUCT_OPS(eevdf_stopping, struct task_struct *p, bool runnable)
{
	struct task_ctx *tc;
	u64 now_ns;
	u64 runtime_ns;
	u64 old_vruntime;

	tc = bpf_task_storage_get(&task_ctxs, p, 0, 0);
	if (!tc) {
		/* No state: nothing to charge. */
		return;
	}

	now_ns = bpf_ktime_get_ns();

	/* Timestamp is set by running(); guard against a missing/odd timestamp. */
	if (tc->last_run_ns && now_ns > tc->last_run_ns)
		runtime_ns = now_ns - tc->last_run_ns;
	else
		runtime_ns = 0;

	tc->last_run_ns = 0;

	/*
	 * EEVDF weighted accounting:
	 *   vruntime += delta_exec * NICE_0_LOAD / weight
	 */
	old_vruntime = tc->vruntime;
	tc->vruntime += scale_by_weight(runtime_ns, tc->weight);

	/* Refresh the task's contribution to avg_vruntime. */
	avg_update_task(tc, old_vruntime);

	/* Compute and clamp virtual lag. */
	tc->lag = clamp_lag(tc, (s64)(avg_vruntime - tc->vruntime));

	/*
	 * If the task is going to sleep, or the core consumed its handed-out
	 * slice (p->scx.slice == 0), the current request is finished. Mark it
	 * exhausted so enqueue() creates a fresh slice and deadline. A sleeping
	 * task also stops contributing to the runnable weighted average; its
	 * clamped lag is preserved for wakeup placement.
	 */
	if (!runnable) {
		avg_remove_task(tc);
		tc->slice_ns = 0;
		tc->deadline = tc->vruntime;
	} else if (!p->scx.slice || tc->vruntime >= tc->deadline) {
		tc->slice_ns = 0;
		tc->deadline = tc->vruntime;
	}
}

SCX_OPS_DEFINE(eevdf_ops,
	       .select_cpu	= (void *)eevdf_select_cpu,
	       .enqueue		= (void *)eevdf_enqueue,
	       .dispatch	= (void *)eevdf_dispatch,
	       .running		= (void *)eevdf_running,
	       .stopping	= (void *)eevdf_stopping,
	       .init_task	= (void *)eevdf_init_task,
	       .enable		= (void *)eevdf_enable,
	       .disable		= (void *)eevdf_disable,
	       .set_weight	= (void *)eevdf_set_weight,
	       .init		= (void *)eevdf_init,
	       .exit		= (void *)eevdf_exit,
	       .timeout_ms	= 5000,
	       .name		= "eevdf");
