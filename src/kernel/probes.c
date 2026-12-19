/*
 * X-Ray Vision — eBPF Kernel Telemetry Probes (BCC)
 *
 * Hooks:
 *   - tracepoint:sched:sched_process_fork   -> auto-inherit child PIDs into tracked_pids
 *   - tracepoint:sched:sched_process_exit   -> emit EVENT_EXIT and prune tracked_pids
 *   - tracepoint:syscalls:sys_enter_openat  -> file access attempts
 *   - tracepoint:syscalls:sys_enter_execve  -> child process execution & argv[1]
 *   - kprobe:tcp_v4_connect                 -> outbound IPv4 address & destination port
 *   - tracepoint:syscalls:sys_enter_unlinkat-> file deletion attempts
 *
 * Verifier Safety:
 *   Uses a BPF_PERCPU_ARRAY scratch buffer instead of stack-allocating struct event_t
 *   (~440 bytes) so every probe stays well under the Linux 512-byte eBPF stack limit.
 */

#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/in.h>
#include <net/sock.h>
#include <bcc/proto.h>

#define EVENT_OPENAT      1
#define EVENT_EXECVE      2
#define EVENT_TCP_CONNECT 3
#define EVENT_UNLINKAT    4
#define EVENT_EXIT        5

#define MAX_FILENAME_LEN  256
#define MAX_ARGS_LEN      128

struct event_t {
    u64 timestamp_ns;
    u32 pid;
    u32 ppid;
    u32 uid;
    u32 event_type;
    u32 daddr;
    u16 dport;
    s32 flags;
    char comm[TASK_COMM_LEN];
    char filename[MAX_FILENAME_LEN];
    char args[MAX_ARGS_LEN];
};

/* Target PIDs and their dynamically inherited child PIDs (tgid -> 1). */
BPF_HASH(tracked_pids, u32, u8, 4096);

/* Per-CPU scratch buffer to avoid 512-byte eBPF stack overflow. */
BPF_PERCPU_ARRAY(event_scratch, struct event_t, 1);

/* Perf ring buffer streaming telemetry records to user space. */
BPF_PERF_OUTPUT(events);

/*
 * Helper: read parent TGID safely from current task_struct.
 */
static __always_inline u32 get_current_ppid(void) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = NULL;
    u32 ppid = 0;

    if (!task) {
        return 0;
    }
    bpf_probe_read_kernel(&parent, sizeof(parent), &task->real_parent);
    if (parent) {
        bpf_probe_read_kernel(&ppid, sizeof(ppid), &parent->tgid);
    }
    return ppid;
}

/*
 * Helper: check if pid (or its parent) is tracked. If parent is tracked,
 * dynamically insert pid into tracked_pids so grandchildren are captured too.
 */
static __always_inline int is_tracked_or_inherit(u32 pid, u32 *out_ppid) {
    u32 ppid = get_current_ppid();
    if (out_ppid) {
        *out_ppid = ppid;
    }

    u8 *found = tracked_pids.lookup(&pid);
    if (found) {
        return 1;
    }

    if (ppid != 0) {
        u8 *parent_found = tracked_pids.lookup(&ppid);
        if (parent_found) {
            u8 one = 1;
            tracked_pids.update(&pid, &one);
            return 1;
        }
    }
    return 0;
}

/*
 * Helper: fetch zeroed per-CPU event_t buffer populated with common metadata.
 */
static __always_inline struct event_t *alloc_event(u32 event_type, u32 pid, u32 ppid) {
    u32 zero = 0;
    struct event_t *evt = event_scratch.lookup(&zero);
    if (!evt) {
        return NULL;
    }

    evt->timestamp_ns = bpf_ktime_get_ns();
    evt->pid = pid;
    evt->ppid = ppid;
    evt->uid = (u32)bpf_get_current_uid_gid();
    evt->event_type = event_type;
    evt->daddr = 0;
    evt->dport = 0;
    evt->flags = 0;
    evt->filename[0] = '\0';
    evt->args[0] = '\0';
    bpf_get_current_comm(&evt->comm, sizeof(evt->comm));
    return evt;
}

/* 1. Propagate tracking immediately when a tracked process forks/clones. */
TRACEPOINT_PROBE(sched, sched_process_fork) {
    u32 parent_pid = args->parent_pid;
    u32 child_pid = args->child_pid;

    u8 *parent_found = tracked_pids.lookup(&parent_pid);
    if (parent_found) {
        u8 one = 1;
        tracked_pids.update(&child_pid, &one);
    }
    return 0;
}

/* 2. Emit exit notification and prune tracked_pids when a tracked process exits. */
TRACEPOINT_PROBE(sched, sched_process_exit) {
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;
    u32 tid = (u32)id;

    /* Only emit/prune when the thread group leader exits. */
    if (pid != tid) {
        return 0;
    }

    u8 *found = tracked_pids.lookup(&pid);
    if (!found) {
        return 0;
    }

    u32 ppid = get_current_ppid();
    struct event_t *evt = alloc_event(EVENT_EXIT, pid, ppid);
    if (evt) {
        events.perf_submit(args, evt, sizeof(*evt));
    }

    tracked_pids.delete(&pid);
    return 0;
}

/* 3. Capture file open attempts via sys_enter_openat. */
TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u32 ppid = 0;
    if (!is_tracked_or_inherit(pid, &ppid)) {
        return 0;
    }

    struct event_t *evt = alloc_event(EVENT_OPENAT, pid, ppid);
    if (!evt) {
        return 0;
    }

    evt->flags = (s32)args->flags;
    bpf_probe_read_user_str(&evt->filename, sizeof(evt->filename), args->filename);
    events.perf_submit(args, evt, sizeof(*evt));
    return 0;
}

/* 4. Capture child process executions and first CLI argument via sys_enter_execve. */
TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u32 ppid = 0;
    if (!is_tracked_or_inherit(pid, &ppid)) {
        return 0;
    }

    struct event_t *evt = alloc_event(EVENT_EXECVE, pid, ppid);
    if (!evt) {
        return 0;
    }

    bpf_probe_read_user_str(&evt->filename, sizeof(evt->filename), args->filename);

    const char *const *argv = (const char *const *)args->argv;
    const char *arg1 = NULL;
    if (argv) {
        bpf_probe_read_user(&arg1, sizeof(arg1), &argv[1]);
        if (arg1) {
            bpf_probe_read_user_str(&evt->args, sizeof(evt->args), arg1);
        }
    }

    events.perf_submit(args, evt, sizeof(*evt));
    return 0;
}

/* 5. Capture outbound IPv4 TCP connection attempts via kprobe on tcp_v4_connect. */
int kprobe__tcp_v4_connect(struct pt_regs *ctx, struct sock *sk, struct sockaddr *uaddr, int addr_len) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u32 ppid = 0;
    if (!is_tracked_or_inherit(pid, &ppid)) {
        return 0;
    }

    if (!uaddr || addr_len < (int)sizeof(struct sockaddr_in)) {
        return 0;
    }

    struct sockaddr_in sin = {};
    bpf_probe_read_kernel(&sin, sizeof(sin), uaddr);
    if (sin.sin_family != AF_INET) {
        return 0;
    }

    struct event_t *evt = alloc_event(EVENT_TCP_CONNECT, pid, ppid);
    if (!evt) {
        return 0;
    }

    evt->daddr = sin.sin_addr.s_addr;
    evt->dport = bpf_ntohs(sin.sin_port);
    events.perf_submit(ctx, evt, sizeof(*evt));
    return 0;
}

/* 6. Capture file deletion attempts via sys_enter_unlinkat. */
TRACEPOINT_PROBE(syscalls, sys_enter_unlinkat) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u32 ppid = 0;
    if (!is_tracked_or_inherit(pid, &ppid)) {
        return 0;
    }

    struct event_t *evt = alloc_event(EVENT_UNLINKAT, pid, ppid);
    if (!evt) {
        return 0;
    }

    evt->flags = (s32)args->flag;
    bpf_probe_read_user_str(&evt->filename, sizeof(evt->filename), args->pathname);
    events.perf_submit(args, evt, sizeof(*evt));
    return 0;
}
