// SPDX-License-Identifier: Dual BSD/GPL
/*
 * AEGIS — Autonomous eBPF Guard & Inspection System
 * Production libbpf CO-RE Kernel Engine
 *
 * Features:
 *   #6 libbpf CO-RE + BPF_MAP_TYPE_RINGBUF for strictly ordered event streaming
 *   #7 In-kernel PID/noise filtering maps + PERCPU_ARRAY live counters
 *   #1 In-kernel blocking via bpf_send_signal(SIGSTOP) + optional SEC("lsm/file_open")
 *   #8 Modern evasion probes: memfd_create, execveat, and io_uring_submit_req
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "aegis_common.h"

#ifndef AF_INET
#define AF_INET 2
#endif

#ifndef SIGSTOP
#define SIGSTOP 19
#endif

#ifndef SIGKILL
#define SIGKILL 9
#endif

#ifndef EPERM
#define EPERM 1
#endif

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct aegis_path_buf {
    char buf[AEGIS_MAX_TARGET_LEN];
};

/* ── BPF Maps ────────────────────────────────────────────────────────────── */

/* #6 Strictly ordered ring buffer */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, AEGIS_RINGBUF_SIZE);
} rb SEC(".maps");

/* Target PIDs and dynamically inherited children (tgid -> 1) */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, AEGIS_MAX_TRACKED_PIDS);
    __type(key, __u32);
    __type(value, __u8);
} tracked_pids SEC(".maps");

/* #7 Ignored PIDs (AEGIS daemon, user exclusions) dropped before ringbuf_reserve */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, AEGIS_MAX_IGNORED_PIDS);
    __type(key, __u32);
    __type(value, __u8);
} ignored_pids SEC(".maps");

/* #7 Runtime filter & blocking control flags (index 0) */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct aegis_filter_config);
} filter_config SEC(".maps");

/* #1 Sensitive exact/prefix targets blocked directly in kernel */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, AEGIS_MAX_BLOCKED_TARGETS);
    __type(key, struct aegis_target_key);
    __type(value, __u8);
} blocked_targets SEC(".maps");

/* #7 Per-CPU telemetry counters (zero lock contention) */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct aegis_kernel_stats);
} kernel_stats SEC(".maps");

/* Per-CPU scratch path buffer so probes stay well below the 512-byte stack cap */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct aegis_path_buf);
} path_scratch SEC(".maps");

/* Per-PID rapid unlinkat burst state (ransomware wipe detection in kernel) */
struct aegis_unlink_state {
    __u64 window_start_ns;
    __u32 count;
    __u32 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct aegis_unlink_state);
} unlink_burst SEC(".maps");

/* Per-CPU key scratch buffer for blocked_targets hash lookups */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct aegis_target_key);
} key_scratch SEC(".maps");

/* ── Verifier-Safe Helpers ───────────────────────────────────────────────── */

static __always_inline struct aegis_filter_config *get_cfg(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&filter_config, &zero);
}

static __always_inline struct aegis_kernel_stats *get_stats(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&kernel_stats, &zero);
}

static __always_inline void stat_inc_filtered(void)
{
    struct aegis_kernel_stats *st = get_stats();
    if (st) {
        st->events_filtered++;
    }
}

static __always_inline void stat_inc_block(void)
{
    struct aegis_kernel_stats *st = get_stats();
    if (st) {
        st->in_kernel_blocks++;
    }
}

static __always_inline void stat_inc_kill(void)
{
    struct aegis_kernel_stats *st = get_stats();
    if (st) {
        st->in_kernel_kills++;
    }
}

static __always_inline __u32 get_current_ppid(void)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (!task) {
        return 0;
    }
    return BPF_CORE_READ(task, real_parent, tgid);
}

static __always_inline void copy_str(char *dst, const char *src, int max_len)
{
    int i;
#pragma unroll
    for (i = 0; i < 24; i++) {
        if (i >= max_len - 1)
            break;
        char c = src[i];
        dst[i] = c;
        if (c == '\0')
            return;
    }
    dst[max_len - 1] = '\0';
}

static __always_inline void copy_path_into(char *dst, const char *src)
{
    if (!src) {
        dst[0] = '\0';
        return;
    }
    bpf_probe_read_kernel_str(dst, AEGIS_MAX_TARGET_LEN, src);
}

/* Bounded prefix comparison (verifier-safe) */
static __always_inline int has_prefix(const char *s, const char *prefix, int len)
{
    int i;
    for (i = 0; i < 24; i++) {
        if (i >= len)
            return 1;
        if (s[i] != prefix[i])
            return 0;
    }
    return 1;
}

/* Bounded substring check for fixed short tokens (e.g. "fake_id_rsa", "/.env") */
static __always_inline int contains_token(const char *s, const char *tok, int tok_len)
{
    int i, j;
    for (i = 0; i < 192; i++) {
        char c = s[i];
        if (c == '\0')
            return 0;
        if (c == tok[0]) {
            int matched = 1;
            for (j = 1; j < 16; j++) {
                if (j >= tok_len)
                    break;
                if (s[i + j] != tok[j]) {
                    matched = 0;
                    break;
                }
            }
            if (matched)
                return 1;
        }
    }
    return 0;
}

/* #7 Drop benign loader/library noise before calling bpf_ringbuf_reserve() */
static __always_inline int is_noise_path(const char *path)
{
    if (!path || path[0] == '\0')
        return 0;
    if (has_prefix(path, "/usr/lib/", 9))
        return 1;
    if (has_prefix(path, "/lib/", 5))
        return 1;
    if (has_prefix(path, "/lib64/", 7))
        return 1;
    if (has_prefix(path, "/etc/ld.so.cache", 16))
        return 1;
    return 0;
}

/* #1 Check exact hash map plus bounded sensitive path signatures */
static __always_inline int is_blocked_target(const char *path)
{
    if (!path || path[0] == '\0')
        return 0;

    __u32 zero = 0;
    struct aegis_target_key *key = bpf_map_lookup_elem(&key_scratch, &zero);
    if (key) {
        __builtin_memset(key->path, 0, sizeof(key->path));
        bpf_probe_read_kernel_str(key->path, sizeof(key->path), path);
        if (bpf_map_lookup_elem(&blocked_targets, key))
            return 1;
    }

    if (has_prefix(path, "/app/.env", 9))
        return 1;
    if (has_prefix(path, "/etc/shadow", 11))
        return 1;
    if (contains_token(path, "fake_id_rsa", 11))
        return 1;
    if (contains_token(path, "/.ssh/id_rsa", 12))
        return 1;
    if (contains_token(path, "/.env", 5))
        return 1;
    if (contains_token(path, ".kdbx", 5))
        return 1;
    return 0;
}

/* Check ignored_pids first, then tracked_pids / dynamic inheritance / trace_all */
static __always_inline int should_trace(__u32 pid, __u32 *out_ppid)
{
    __u32 ppid = get_current_ppid();
    if (out_ppid)
        *out_ppid = ppid;

    if (bpf_map_lookup_elem(&ignored_pids, &pid)) {
        stat_inc_filtered();
        return 0;
    }

    if (bpf_map_lookup_elem(&tracked_pids, &pid))
        return 1;

    if (ppid != 0 && bpf_map_lookup_elem(&tracked_pids, &ppid)) {
        __u8 one = 1;
        bpf_map_update_elem(&tracked_pids, &pid, &one, BPF_ANY);
        return 1;
    }

    struct aegis_filter_config *cfg = get_cfg();
    if (cfg && cfg->trace_all)
        return 1;

    return 0;
}

/* Common ring buffer reserve + submit helper */
static __always_inline void emit_event(
    __u32 event_type,
    const char *syscall_name,
    __u32 pid,
    __u32 ppid,
    __s32 flags,
    __u32 daddr,
    __u16 dport,
    const char *target,
    const char *args,
    __u8 blocked,
    __u8 block_method,
    __u8 killed)
{
    struct aegis_kernel_stats *st = get_stats();
    struct aegis_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) {
        if (st)
            st->ringbuf_drops++;
        return;
    }

    e->timestamp_ns = bpf_ktime_get_ns();
    e->pid = pid;
    e->ppid = ppid;
    e->uid = (__u32)bpf_get_current_uid_gid();
    e->event_type = event_type;
    e->daddr = daddr;
    e->dport = dport;
    e->blocked_in_kernel = blocked;
    e->block_method = block_method;
    e->in_kernel_killed = killed;
    e->pad = 0;
    e->flags = flags;
    e->syscall[0] = '\0';
    e->target[0] = '\0';
    e->args[0] = '\0';

    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    if (syscall_name)
        copy_str(e->syscall, syscall_name, AEGIS_SYSCALL_NAME_LEN);
    if (target)
        copy_path_into(e->target, target);
    if (args)
        bpf_probe_read_kernel_str(e->args, AEGIS_MAX_ARGS_LEN, args);

    if (st)
        st->events_emitted++;
    bpf_ringbuf_submit(e, 0);
}

/* ── Scheduler Lifecycle Hooks ───────────────────────────────────────────── */

SEC("tp/sched/sched_process_fork")
int aegis_sched_fork(struct trace_event_raw_sched_process_fork *ctx)
{
    __u32 parent_pid = (__u32)ctx->parent_pid;
    __u32 child_pid = (__u32)ctx->child_pid;

    if (bpf_map_lookup_elem(&ignored_pids, &child_pid))
        return 0;

    if (bpf_map_lookup_elem(&tracked_pids, &parent_pid)) {
        __u8 one = 1;
        bpf_map_update_elem(&tracked_pids, &child_pid, &one, BPF_ANY);
    }
    return 0;
}

SEC("tp/sched/sched_process_exit")
int aegis_sched_exit(struct trace_event_raw_sched_process_template *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    __u32 pid = (__u32)(id >> 32);
    __u32 tid = (__u32)id;

    if (pid != tid)
        return 0;
    if (!bpf_map_lookup_elem(&tracked_pids, &pid))
        return 0;

    __u32 ppid = get_current_ppid();
    emit_event(AEGIS_EVT_EXIT, "exit", pid, ppid, 0, 0, 0, NULL, NULL, 0, AEGIS_BLOCK_NONE, 0);
    bpf_map_delete_elem(&tracked_pids, &pid);
    return 0;
}

/* ── Core Syscall Tracepoints & Kprobe ───────────────────────────────────── */

SEC("tp/syscalls/sys_enter_openat")
int aegis_enter_openat(struct trace_event_raw_sys_enter *ctx)
{
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    __u32 ppid = 0;
    if (!should_trace(pid, &ppid))
        return 0;

    __u32 zero = 0;
    struct aegis_path_buf *pb = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!pb)
        return 0;
    pb->buf[0] = '\0';

    const char *fname = (const char *)ctx->args[1];
    if (fname)
        bpf_probe_read_user_str(pb->buf, sizeof(pb->buf), fname);

    struct aegis_filter_config *cfg = get_cfg();
    if (cfg && cfg->filtering_enabled && is_noise_path(pb->buf)) {
        stat_inc_filtered();
        return 0;
    }

    __u8 blocked = 0;
    __u8 killed = 0;
    __u8 method = AEGIS_BLOCK_NONE;
    if (cfg && is_blocked_target(pb->buf)) {
        if (cfg->in_kernel_kill) {
            bpf_send_signal(SIGKILL);
            stat_inc_kill();
            stat_inc_block();
            blocked = 1;
            killed = 1;
            method = AEGIS_BLOCK_SIGKILL;
        } else if (cfg->in_kernel_blocking) {
            bpf_send_signal(SIGSTOP);
            stat_inc_block();
            blocked = 1;
            method = AEGIS_BLOCK_SIGSTOP;
        }
    }

    emit_event(
        AEGIS_EVT_OPENAT,
        "openat",
        pid,
        ppid,
        (__s32)ctx->args[2],
        0,
        0,
        pb->buf,
        NULL,
        blocked,
        method,
        killed);
    return 0;
}

SEC("tp/syscalls/sys_enter_execve")
int aegis_enter_execve(struct trace_event_raw_sys_enter *ctx)
{
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    __u32 ppid = 0;
    if (!should_trace(pid, &ppid))
        return 0;

    __u32 zero = 0;
    struct aegis_path_buf *pb = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!pb)
        return 0;
    pb->buf[0] = '\0';

    const char *fname = (const char *)ctx->args[0];
    if (fname)
        bpf_probe_read_user_str(pb->buf, sizeof(pb->buf), fname);

    char arg1_buf[AEGIS_MAX_ARGS_LEN] = {};
    const char *const *argv = (const char *const *)ctx->args[1];
    if (argv) {
        const char *arg1 = NULL;
        bpf_probe_read_user(&arg1, sizeof(arg1), &argv[1]);
        if (arg1)
            bpf_probe_read_user_str(arg1_buf, sizeof(arg1_buf), arg1);
    }

    emit_event(AEGIS_EVT_EXECVE, "execve", pid, ppid, 0, 0, 0, pb->buf, arg1_buf, 0, AEGIS_BLOCK_NONE, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_unlinkat")
int aegis_enter_unlinkat(struct trace_event_raw_sys_enter *ctx)
{
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    __u32 ppid = 0;
    if (!should_trace(pid, &ppid))
        return 0;

    __u32 zero = 0;
    struct aegis_path_buf *pb = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!pb)
        return 0;
    pb->buf[0] = '\0';

    const char *pathname = (const char *)ctx->args[1];
    if (pathname)
        bpf_probe_read_user_str(pb->buf, sizeof(pb->buf), pathname);

    struct aegis_filter_config *cfg = get_cfg();
    __u8 blocked = 0;
    __u8 killed = 0;
    __u8 method = AEGIS_BLOCK_NONE;

    /* Per-PID sliding 5s unlinkat burst counter (triggers enforcement at >=3 rapid deletes) */
    __u8 burst_hit = 0;
    __u64 now_ns = bpf_ktime_get_ns();
    struct aegis_unlink_state *ust = bpf_map_lookup_elem(&unlink_burst, &pid);
    if (!ust) {
        struct aegis_unlink_state init = { .window_start_ns = now_ns, .count = 1, .pad = 0 };
        bpf_map_update_elem(&unlink_burst, &pid, &init, BPF_ANY);
    } else {
        if ((now_ns - ust->window_start_ns) > 5000000000ULL) {
            ust->window_start_ns = now_ns;
            ust->count = 1;
        } else {
            ust->count += 1;
        }
        if (ust->count >= 3)
            burst_hit = 1;
    }

    if (cfg && (is_blocked_target(pb->buf) || burst_hit)) {
        if (cfg->in_kernel_kill) {
            bpf_send_signal(SIGKILL);
            stat_inc_kill();
            stat_inc_block();
            blocked = 1;
            killed = 1;
            method = AEGIS_BLOCK_SIGKILL;
        } else if (cfg->in_kernel_blocking) {
            bpf_send_signal(SIGSTOP);
            stat_inc_block();
            blocked = 1;
            method = AEGIS_BLOCK_SIGSTOP;
        }
    }

    emit_event(
        AEGIS_EVT_UNLINKAT,
        "unlinkat",
        pid,
        ppid,
        (__s32)ctx->args[2],
        0,
        0,
        pb->buf,
        NULL,
        blocked,
        method,
        killed);
    return 0;
}

SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(aegis_tcp_v4_connect, struct sock *sk, struct sockaddr *uaddr, int addr_len)
{
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    __u32 ppid = 0;
    if (!should_trace(pid, &ppid))
        return 0;

    if (!uaddr || addr_len < (int)sizeof(struct sockaddr_in))
        return 0;

    struct sockaddr_in sin = {};
    if (bpf_probe_read_kernel(&sin, sizeof(sin), uaddr) != 0)
        return 0;
    if (sin.sin_family != AF_INET)
        return 0;

    emit_event(
        AEGIS_EVT_TCP_CONNECT,
        "tcp_v4_connect",
        pid,
        ppid,
        0,
        sin.sin_addr.s_addr,
        bpf_ntohs(sin.sin_port),
        NULL,
        NULL,
        0,
        AEGIS_BLOCK_NONE,
        0);
    return 0;
}

/* ── #8 Modern Evasion Probes: Fileless (memfd/execveat) & io_uring ──────── */

SEC("tp/syscalls/sys_enter_memfd_create")
int aegis_enter_memfd_create(struct trace_event_raw_sys_enter *ctx)
{
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    __u32 ppid = 0;
    if (!should_trace(pid, &ppid))
        return 0;

    __u32 zero = 0;
    struct aegis_path_buf *pb = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!pb)
        return 0;
    pb->buf[0] = '\0';

    const char *uname = (const char *)ctx->args[0];
    if (uname)
        bpf_probe_read_user_str(pb->buf, sizeof(pb->buf), uname);

    struct aegis_filter_config *cfg = get_cfg();
    __u8 blocked = 0;
    __u8 killed = 0;
    __u8 method = AEGIS_BLOCK_NONE;
    if (cfg && cfg->in_kernel_kill) {
        bpf_send_signal(SIGKILL);
        stat_inc_kill();
        stat_inc_block();
        blocked = 1;
        killed = 1;
        method = AEGIS_BLOCK_SIGKILL;
    } else if (cfg && cfg->in_kernel_blocking) {
        bpf_send_signal(SIGSTOP);
        stat_inc_block();
        blocked = 1;
        method = AEGIS_BLOCK_SIGSTOP;
    }

    emit_event(
        AEGIS_EVT_MEMFD_CREATE,
        "memfd_create",
        pid,
        ppid,
        (__s32)ctx->args[1],
        0,
        0,
        pb->buf,
        "T1620 fileless RAM staging",
        blocked,
        method,
        killed);
    return 0;
}

SEC("tp/syscalls/sys_enter_execveat")
int aegis_enter_execveat(struct trace_event_raw_sys_enter *ctx)
{
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    __u32 ppid = 0;
    if (!should_trace(pid, &ppid))
        return 0;

    __u32 zero = 0;
    struct aegis_path_buf *pb = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!pb)
        return 0;
    pb->buf[0] = '\0';

    const char *fname = (const char *)ctx->args[1];
    if (fname)
        bpf_probe_read_user_str(pb->buf, sizeof(pb->buf), fname);

    __s32 flags = (__s32)ctx->args[4];
    struct aegis_filter_config *cfg = get_cfg();
    __u8 blocked = 0;
    __u8 killed = 0;
    __u8 method = AEGIS_BLOCK_NONE;
    if (cfg && cfg->in_kernel_kill) {
        bpf_send_signal(SIGKILL);
        stat_inc_kill();
        stat_inc_block();
        blocked = 1;
        killed = 1;
        method = AEGIS_BLOCK_SIGKILL;
    } else if (cfg && cfg->in_kernel_blocking) {
        bpf_send_signal(SIGSTOP);
        stat_inc_block();
        blocked = 1;
        method = AEGIS_BLOCK_SIGSTOP;
    }

    const char *note = (flags & AT_EMPTY_PATH) ? "AT_EMPTY_PATH (memfd exec)" : "execveat";
    emit_event(
        AEGIS_EVT_EXECVEAT,
        "execveat",
        pid,
        ppid,
        flags,
        0,
        0,
        pb->buf[0] ? pb->buf : "/proc/self/fd/memfd",
        note,
        blocked,
        method,
        killed);
    return 0;
}

SEC("tp/io_uring/io_uring_submit_req")
int aegis_io_uring_submit(void *ctx)
{
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    __u32 ppid = 0;
    if (!should_trace(pid, &ppid))
        return 0;

    __s32 opcode = -1;
    struct trace_event_raw_io_uring_submit_req *tp = ctx;
    if (bpf_core_field_exists(tp->opcode)) {
        opcode = (__s32)BPF_CORE_READ(tp, opcode);
    }

    struct aegis_filter_config *cfg = get_cfg();
    __u8 blocked = 0;
    __u8 killed = 0;
    __u8 method = AEGIS_BLOCK_NONE;
    if (cfg && cfg->in_kernel_kill) {
        bpf_send_signal(SIGKILL);
        stat_inc_kill();
        stat_inc_block();
        blocked = 1;
        killed = 1;
        method = AEGIS_BLOCK_SIGKILL;
    } else if (cfg && cfg->in_kernel_blocking) {
        bpf_send_signal(SIGSTOP);
        stat_inc_block();
        blocked = 1;
        method = AEGIS_BLOCK_SIGSTOP;
    }

    emit_event(
        AEGIS_EVT_IO_URING_SUBMIT,
        "io_uring_submit_req",
        pid,
        ppid,
        opcode,
        0,
        0,
        "io_uring:sqe_submit",
        "async io_uring syscall bypass",
        blocked,
        method,
        killed);
    return 0;
}

/* ── #1 Optional LSM BPF Hook (auto-loaded only when LSM=bpf is active) ─── */

SEC("lsm/file_open")
int BPF_PROG(aegis_lsm_file_open, struct file *file)
{
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    __u32 ppid = 0;
    if (!should_trace(pid, &ppid))
        return 0;

    struct aegis_filter_config *cfg = get_cfg();
    if (!cfg || (!cfg->lsm_blocking && !cfg->in_kernel_blocking))
        return 0;

    if (!file)
        return 0;

    __u32 zero = 0;
    struct aegis_path_buf *pb = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!pb)
        return 0;
    pb->buf[0] = '\0';

    const unsigned char *dname = BPF_CORE_READ(file, f_path.dentry, d_name.name);
    if (dname)
        bpf_probe_read_kernel_str(pb->buf, sizeof(pb->buf), dname);

    if (is_blocked_target(pb->buf)) {
        stat_inc_block();
        emit_event(
            AEGIS_EVT_LSM_FILE_OPEN,
            "openat",
            pid,
            ppid,
            0,
            0,
            0,
            pb->buf,
            "LSM file_open denied (-EPERM)",
            1,
            AEGIS_BLOCK_LSM_EPERM,
            0);
        return -EPERM;
    }
    return 0;
}
