// SPDX-License-Identifier: GPL-2.0-only
/* Per-process GPU memory totals, projected into the reader's PID namespace. */
#include <linux/cred.h>
#include <linux/hashtable.h>
#include <linux/module.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <trace/events/gpu_mem.h>

#define PROC_NAME "mirage_gpu_stats"
#define MAX_SAMPLES 1024

struct gpu_sample {
	struct pid *tgid;
	u64 mem_bytes;
	u32 gpu_id;
};

struct gpu_slot {
	struct hlist_node node;
	struct list_head order;
	struct gpu_sample sample;
};

static DEFINE_SPINLOCK(stats_lock);
static DEFINE_HASHTABLE(by_tgid, 8);
static struct gpu_slot slots[MAX_SAMPLES];
/* Free slots first, then live slots from least to most recently updated. */
static LIST_HEAD(slot_order);

static struct gpu_slot *lookup_slot(pid_t host_tgid, u32 gpu_id)
{
	struct gpu_slot *slot;

	hash_for_each_possible(by_tgid, slot, node, host_tgid) {
		if (pid_nr(slot->sample.tgid) == host_tgid &&
		    slot->sample.gpu_id == gpu_id)
			return slot;
	}
	return NULL;
}

/* Use the typed register_trace_* wrapper below so the compiler checks the
 * callback against the trace event's TP_PROTO, including for KCFI builds.
 */
static void gpu_mem_update(void *data, uint32_t gpu_id, uint32_t host_tgid,
			   uint64_t size)
{
	struct pid *pid = NULL, *retired = NULL;
	struct gpu_slot *slot;
	unsigned long flags;

	/* PID zero is a device-wide total, not a process in this namespace. */
	if (!host_tgid || host_tgid > INT_MAX)
		return;

	rcu_read_lock();
	if (size) {
		/* find_get_pid() would interpret the host number in current's ns.
		 * Pin the actual PID object so reuse cannot reassign a stale row.
		 */
		pid = find_pid_ns(host_tgid, &init_pid_ns);
		if (!pid || !pid_task(pid, PIDTYPE_TGID)) {
			rcu_read_unlock();
			return;
		}
	}

	spin_lock_irqsave(&stats_lock, flags);
	slot = lookup_slot(host_tgid, gpu_id);
	if (!size) {
		/* A final zero can arrive after the task has disappeared. */
		if (slot) {
			hash_del(&slot->node);
			list_move(&slot->order, &slot_order);
			retired = slot->sample.tgid;
			slot->sample.tgid = NULL;
		}
	} else {
		if (!slot) {
			slot = list_first_entry(&slot_order, struct gpu_slot, order);
			if (slot->sample.tgid)
				hash_del(&slot->node);
			hash_add(by_tgid, &slot->node, host_tgid);
		}
		if (slot->sample.tgid != pid) {
			retired = slot->sample.tgid;
			slot->sample.tgid = get_pid(pid);
		}
		slot->sample.gpu_id = gpu_id;
		slot->sample.mem_bytes = size;
		list_move_tail(&slot->order, &slot_order);
	}
	spin_unlock_irqrestore(&stats_lock, flags);
	rcu_read_unlock();
	put_pid(retired);
}

static void show_sample(struct seq_file *m, const struct gpu_sample *sample)
{
	pid_t nr = pid_vnr(sample->tgid);
	struct task_struct *task;
	char comm[TASK_COMM_LEN];
	u64 start_boottime_ns;
	uid_t uid;

	if (!nr)
		return;

	rcu_read_lock();
	task = pid_task(sample->tgid, PIDTYPE_TGID);
	if (!task) {
		rcu_read_unlock();
		return;
	}
	uid = __kuid_val(task_uid(task));
	start_boottime_ns = task->start_boottime;
	get_task_comm(comm, task);
	rcu_read_unlock();

	seq_printf(m, "%d\t%d\t%u\t%llu\t%u\t%llu\t", nr, pid_nr(sample->tgid),
		   uid, (unsigned long long)start_boottime_ns,
		   sample->gpu_id, sample->mem_bytes);
	seq_escape(m, comm, "\\\t\r\n");
	seq_putc(m, '\n');
}

static int gpu_stats_show(struct seq_file *m, void *unused)
{
	struct gpu_sample *snapshot;
	struct gpu_slot *slot;
	unsigned int i, count = 0;
	unsigned long flags;

	snapshot = kvmalloc_array(MAX_SAMPLES, sizeof(*snapshot), GFP_KERNEL);
	if (!snapshot)
		return -ENOMEM;

	/* Neither task locks nor seq_file formatting belong under stats_lock. */
	spin_lock_irqsave(&stats_lock, flags);
	list_for_each_entry_reverse(slot, &slot_order, order) {
		if (!slot->sample.tgid)
			break;
		snapshot[count] = slot->sample;
		get_pid(snapshot[count].tgid);
		count++;
	}
	spin_unlock_irqrestore(&stats_lock, flags);

	seq_puts(m, "# version=1\npid\thost_tgid\tuid\tstart_boottime_ns\tgpu_id\tmem_bytes\tcomm\n");
	for (i = 0; i < count; i++) {
		if (!seq_has_overflowed(m))
			show_sample(m, &snapshot[i]);
		put_pid(snapshot[i].tgid);
	}
	kvfree(snapshot);
	return 0;
}

static void stop_tracking(void)
{
	unsigned int i;

	unregister_trace_gpu_mem_total(gpu_mem_update, NULL);
	tracepoint_synchronize_unregister();
	for (i = 0; i < ARRAY_SIZE(slots); i++)
		put_pid(slots[i].sample.tgid);
}

static int __init gpu_stats_init(void)
{
	unsigned int i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(slots); i++)
		list_add(&slots[i].order, &slot_order);

	ret = register_trace_gpu_mem_total(gpu_mem_update, NULL);
	if (ret)
		return ret;
	if (!proc_create_single(PROC_NAME, 0444, NULL, gpu_stats_show)) {
		stop_tracking();
		return -ENOMEM;
	}
	return 0;
}

static void __exit gpu_stats_exit(void)
{
	remove_proc_entry(PROC_NAME, NULL);
	stop_tracking();
}

module_init(gpu_stats_init);
module_exit(gpu_stats_exit);
MODULE_DESCRIPTION("PID namespace-aware GPU memory totals from gpu_mem_total");
MODULE_LICENSE("GPL");
