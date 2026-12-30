#ifndef AEGIS_COMMON_H
#define AEGIS_COMMON_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#include <stdint.h>
#endif

#define AEGIS_TASK_COMM_LEN       16
#define AEGIS_SYSCALL_NAME_LEN    24
#define AEGIS_MAX_TARGET_LEN      256
#define AEGIS_MAX_ARGS_LEN        128
#define AEGIS_MAX_TRACKED_PIDS    4096
#define AEGIS_MAX_IGNORED_PIDS    1024
#define AEGIS_MAX_BLOCKED_TARGETS 64
#define AEGIS_BLOCKED_KEY_LEN     64
#define AEGIS_RINGBUF_SIZE        (256 * 1024)

/* Event types emitted over BPF_MAP_TYPE_RINGBUF */
#define AEGIS_EVT_OPENAT          1
#define AEGIS_EVT_EXECVE          2
#define AEGIS_EVT_TCP_CONNECT     3
#define AEGIS_EVT_UNLINKAT        4
#define AEGIS_EVT_EXIT            5
#define AEGIS_EVT_MEMFD_CREATE    6
#define AEGIS_EVT_EXECVEAT        7
#define AEGIS_EVT_IO_URING_SUBMIT 8
#define AEGIS_EVT_LSM_FILE_OPEN   9

/* In-kernel blocking / containment methods */
#define AEGIS_BLOCK_NONE          0
#define AEGIS_BLOCK_SIGSTOP       1
#define AEGIS_BLOCK_LSM_EPERM     2
#define AEGIS_BLOCK_SIGKILL       3

/* Shared ring-buffer event payload (strictly ordered via BPF_MAP_TYPE_RINGBUF) */
struct aegis_event {
    __u64 timestamp_ns;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 event_type;
    __u32 daddr;
    __u16 dport;
    __u8  blocked_in_kernel;
    __u8  block_method;
    __u8  in_kernel_killed;
    __u8  pad;
    __s32 flags;
    char  syscall[AEGIS_SYSCALL_NAME_LEN];
    char  comm[AEGIS_TASK_COMM_LEN];
    char  target[AEGIS_MAX_TARGET_LEN];
    char  args[AEGIS_MAX_ARGS_LEN];
};

/* Runtime control flags stored in filter_config[0] */
struct aegis_filter_config {
    __u32 filtering_enabled;   /* 1 = drop benign loader noise before ringbuf_reserve */
    __u32 in_kernel_blocking;  /* 1 = call bpf_send_signal(SIGSTOP) on blocked/evasion hits */
    __u32 lsm_blocking;        /* 1 = return -EPERM from lsm/file_open on blocked paths */
    __u32 trace_all;           /* 0 = strict tracked_pids filtering; 1 = system-wide */
    __u32 in_kernel_kill;      /* 1 = call bpf_send_signal(SIGKILL) on critical/evasion hits */
};

/* Fixed-size key for blocked_targets hash map */
struct aegis_target_key {
    char path[AEGIS_BLOCKED_KEY_LEN];
};

/* Per-CPU kernel observability counters (aggregated every 1s in user space) */
struct aegis_kernel_stats {
    __u64 events_emitted;
    __u64 events_filtered;
    __u64 ringbuf_drops;
    __u64 in_kernel_blocks;
    __u64 in_kernel_kills;
};

#endif /* AEGIS_COMMON_H */
