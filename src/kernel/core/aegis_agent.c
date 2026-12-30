/*
 * AEGIS — Userspace libbpf CO-RE Loader & JSON Telemetry Agent
 *
 * - Loads aegis.skel.h, detects LSM BPF support via /sys/kernel/security/lsm
 * - Streams ordered ring-buffer events as JSON lines to stdout
 * - Emits aggregated PERCPU_ARRAY kernel_stats every 1 second
 * - Reads non-blocking JSON commands from stdin to update BPF maps live:
 *     {"cmd": "set_filtering", "enabled": false}
 *     {"cmd": "set_in_kernel_block", "enabled": true}
 *     {"cmd": "set_in_kernel_kill", "enabled": true}
 *     {"cmd": "track_pid", "pid": 1234}
 *     {"cmd": "ignore_pid", "pid": 5678}
 *     {"cmd": "block_target", "path": "/app/.env"}
 *     {"cmd": "shutdown"}
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "aegis_common.h"
#include "aegis.skel.h"

static volatile sig_atomic_t g_exiting = 0;
static bool g_lsm_active = false;
static struct aegis_filter_config g_cfg = {
    .filtering_enabled = 1,
    .in_kernel_blocking = 0,
    .lsm_blocking = 0,
    .trace_all = 0,
    .in_kernel_kill = 0,
};

static void on_sig(int sig)
{
    (void)sig;
    g_exiting = 1;
}

static int libbpf_log_cb(enum libbpf_print_level level, const char *fmt, va_list args)
{
    if (level == LIBBPF_DEBUG)
        return 0;
    return vfprintf(stderr, fmt, args);
}

static bool kernel_has_bpf_lsm(void)
{
    FILE *fp = fopen("/sys/kernel/security/lsm", "r");
    if (!fp)
        return false;
    char buf[512] = {};
    bool found = false;
    if (fgets(buf, sizeof(buf), fp)) {
        char *saveptr = NULL;
        for (char *tok = strtok_r(buf, ",\n\r ", &saveptr); tok; tok = strtok_r(NULL, ",\n\r ", &saveptr)) {
            if (strcmp(tok, "bpf") == 0) {
                found = true;
                break;
            }
        }
    }
    fclose(fp);
    return found;
}

static void print_json_escaped(const char *s)
{
    fputc('"', stdout);
    for (const unsigned char *p = (const unsigned char *)s; p && *p; p++) {
        switch (*p) {
        case '"':  fputs("\\\"", stdout); break;
        case '\\': fputs("\\\\", stdout); break;
        case '\b': fputs("\\b", stdout);  break;
        case '\f': fputs("\\f", stdout);  break;
        case '\n': fputs("\\n", stdout);  break;
        case '\r': fputs("\\r", stdout);  break;
        case '\t': fputs("\\t", stdout);  break;
        default:
            if (*p < 0x20)
                fprintf(stdout, "\\u%04x", *p);
            else
                fputc(*p, stdout);
            break;
        }
    }
    fputc('"', stdout);
}

static int handle_rb_event(void *ctx, void *data, size_t data_sz)
{
    (void)ctx;
    if (data_sz < sizeof(struct aegis_event))
        return 0;

    const struct aegis_event *e = (const struct aegis_event *)data;
    char ip_buf[INET_ADDRSTRLEN] = "";
    char target_buf[AEGIS_MAX_TARGET_LEN + 32] = "";

    if (e->event_type == AEGIS_EVT_TCP_CONNECT) {
        struct in_addr addr = { .s_addr = e->daddr };
        inet_ntop(AF_INET, &addr, ip_buf, sizeof(ip_buf));
        snprintf(target_buf, sizeof(target_buf), "%s:%u", ip_buf, (unsigned)e->dport);
    } else {
        snprintf(target_buf, sizeof(target_buf), "%s", e->target);
    }

    const char *method_str = "none";
    if (e->block_method == AEGIS_BLOCK_SIGSTOP)
        method_str = "SIGSTOP";
    else if (e->block_method == AEGIS_BLOCK_LSM_EPERM)
        method_str = "LSM_EPERM";
    else if (e->block_method == AEGIS_BLOCK_SIGKILL)
        method_str = "SIGKILL";

    fputs("{\"type\":\"event\"", stdout);
    fprintf(stdout, ",\"timestamp_ns\":%llu", (unsigned long long)e->timestamp_ns);
    fprintf(stdout, ",\"pid\":%u", e->pid);
    fprintf(stdout, ",\"ppid\":%u", e->ppid);
    fprintf(stdout, ",\"uid\":%u", e->uid);
    fprintf(stdout, ",\"event_type\":%u", e->event_type);
    fprintf(stdout, ",\"flags\":%d", e->flags);
    fputs(",\"syscall\":", stdout);
    print_json_escaped(e->syscall);
    fputs(",\"comm\":", stdout);
    print_json_escaped(e->comm);
    fputs(",\"target\":", stdout);
    print_json_escaped(target_buf);
    fputs(",\"args\":", stdout);
    print_json_escaped(e->args);
    if (e->event_type == AEGIS_EVT_TCP_CONNECT) {
        fputs(",\"ip\":", stdout);
        print_json_escaped(ip_buf);
        fprintf(stdout, ",\"port\":%u", (unsigned)e->dport);
    }
    fprintf(stdout, ",\"blocked_in_kernel\":%s", e->blocked_in_kernel ? "true" : "false");
    fprintf(stdout, ",\"in_kernel_killed\":%s", e->in_kernel_killed ? "true" : "false");
    fputs(",\"block_method\":", stdout);
    print_json_escaped(method_str);
    fputs("}\n", stdout);
    fflush(stdout);
    return 0;
}

static void emit_stats(struct aegis_bpf *skel)
{
    int ncpus = libbpf_num_possible_cpus();
    if (ncpus <= 0)
        return;

    struct aegis_kernel_stats *vals = calloc((size_t)ncpus, sizeof(*vals));
    if (!vals)
        return;

    __u32 zero = 0;
    if (bpf_map_lookup_elem(bpf_map__fd(skel->maps.kernel_stats), &zero, vals) == 0) {
        uint64_t emitted = 0, filtered = 0, drops = 0, blocks = 0, kills = 0;
        for (int i = 0; i < ncpus; i++) {
            emitted  += vals[i].events_emitted;
            filtered += vals[i].events_filtered;
            drops    += vals[i].ringbuf_drops;
            blocks   += vals[i].in_kernel_blocks;
            kills    += vals[i].in_kernel_kills;
        }
        fprintf(
            stdout,
            "{\"type\":\"kernel_stats\",\"events_emitted\":%llu,\"events_filtered\":%llu,"
            "\"ringbuf_drops\":%llu,\"in_kernel_blocks\":%llu,\"in_kernel_kills\":%llu,"
            "\"filtering_enabled\":%s,\"in_kernel_blocking\":%s,\"in_kernel_kill\":%s,"
            "\"lsm_active\":%s}\n",
            (unsigned long long)emitted,
            (unsigned long long)filtered,
            (unsigned long long)drops,
            (unsigned long long)blocks,
            (unsigned long long)kills,
            g_cfg.filtering_enabled ? "true" : "false",
            g_cfg.in_kernel_blocking ? "true" : "false",
            g_cfg.in_kernel_kill ? "true" : "false",
            g_lsm_active ? "true" : "false");
        fflush(stdout);
    }
    free(vals);
}

static void update_cfg_map(struct aegis_bpf *skel)
{
    __u32 zero = 0;
    bpf_map_update_elem(bpf_map__fd(skel->maps.filter_config), &zero, &g_cfg, BPF_ANY);
}

static bool extract_json_bool(const char *line, const char *key, bool *out)
{
    const char *pos = strstr(line, key);
    if (!pos)
        return false;
    pos = strchr(pos, ':');
    if (!pos)
        return false;
    pos++;
    while (*pos == ' ' || *pos == '\t')
        pos++;
    if (strncmp(pos, "true", 4) == 0 || *pos == '1') {
        *out = true;
        return true;
    }
    if (strncmp(pos, "false", 5) == 0 || *pos == '0') {
        *out = false;
        return true;
    }
    return false;
}

static bool extract_json_u32(const char *line, const char *key, __u32 *out)
{
    const char *pos = strstr(line, key);
    if (!pos)
        return false;
    pos = strchr(pos, ':');
    if (!pos)
        return false;
    char *end = NULL;
    unsigned long v = strtoul(pos + 1, &end, 10);
    if (end == pos + 1)
        return false;
    *out = (__u32)v;
    return true;
}

static bool extract_json_str(const char *line, const char *key, char *dst, size_t dst_sz)
{
    const char *pos = strstr(line, key);
    if (!pos)
        return false;
    pos = strchr(pos, ':');
    if (!pos)
        return false;
    pos = strchr(pos, '"');
    if (!pos)
        return false;
    pos++;
    size_t i = 0;
    while (*pos && *pos != '"' && i + 1 < dst_sz) {
        if (*pos == '\\' && pos[1])
            pos++;
        dst[i++] = *pos++;
    }
    dst[i] = '\0';
    return i > 0;
}

static void handle_stdin_cmd(struct aegis_bpf *skel, const char *line)
{
    if (strstr(line, "\"set_filtering\"")) {
        bool en = true;
        if (extract_json_bool(line, "\"enabled\"", &en)) {
            g_cfg.filtering_enabled = en ? 1 : 0;
            update_cfg_map(skel);
        }
    } else if (strstr(line, "\"set_in_kernel_block\"")) {
        bool en = false;
        if (extract_json_bool(line, "\"enabled\"", &en)) {
            g_cfg.in_kernel_blocking = en ? 1 : 0;
            g_cfg.lsm_blocking = (en && g_lsm_active) ? 1 : 0;
            update_cfg_map(skel);
        }
    } else if (strstr(line, "\"set_in_kernel_kill\"")) {
        bool en = false;
        if (extract_json_bool(line, "\"enabled\"", &en)) {
            g_cfg.in_kernel_kill = en ? 1 : 0;
            update_cfg_map(skel);
        }
    } else if (strstr(line, "\"track_pid\"")) {
        __u32 pid = 0;
        if (extract_json_u32(line, "\"pid\"", &pid) && pid > 0) {
            __u8 one = 1;
            bpf_map_update_elem(bpf_map__fd(skel->maps.tracked_pids), &pid, &one, BPF_ANY);
        }
    } else if (strstr(line, "\"ignore_pid\"")) {
        __u32 pid = 0;
        if (extract_json_u32(line, "\"pid\"", &pid) && pid > 0) {
            __u8 one = 1;
            bpf_map_update_elem(bpf_map__fd(skel->maps.ignored_pids), &pid, &one, BPF_ANY);
        }
    } else if (strstr(line, "\"block_target\"")) {
        struct aegis_target_key key = {};
        if (extract_json_str(line, "\"path\"", key.path, sizeof(key.path))) {
            __u8 one = 1;
            bpf_map_update_elem(bpf_map__fd(skel->maps.blocked_targets), &key, &one, BPF_ANY);
        }
    } else if (strstr(line, "\"shutdown\"")) {
        g_exiting = 1;
    }
}

static void poll_stdin(struct aegis_bpf *skel, char *buf, size_t *len, size_t cap)
{
    ssize_t n = read(STDIN_FILENO, buf + *len, cap - *len - 1);
    if (n <= 0)
        return;
    *len += (size_t)n;
    buf[*len] = '\0';

    char *start = buf;
    char *nl;
    while ((nl = strchr(start, '\n')) != NULL) {
        *nl = '\0';
        if (*start)
            handle_stdin_cmd(skel, start);
        start = nl + 1;
    }
    size_t rem = strlen(start);
    if (rem > 0 && start != buf)
        memmove(buf, start, rem);
    *len = rem;
}

static void seed_default_blocked(struct aegis_bpf *skel)
{
    static const char *defaults[] = {
        "/app/.env",
        "fake_id_rsa",
        ".env",
        "/etc/shadow",
    };
    int fd = bpf_map__fd(skel->maps.blocked_targets);
    __u8 one = 1;
    for (size_t i = 0; i < sizeof(defaults) / sizeof(defaults[0]); i++) {
        struct aegis_target_key key = {};
        snprintf(key.path, sizeof(key.path), "%s", defaults[i]);
        bpf_map_update_elem(fd, &key, &one, BPF_ANY);
    }
}

int main(int argc, char **argv)
{
    __u32 init_pid = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) {
            init_pid = (__u32)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--trace-all") == 0) {
            g_cfg.trace_all = 1;
        } else if (strcmp(argv[i], "--in-kernel-block") == 0) {
            g_cfg.in_kernel_blocking = 1;
        } else if (strcmp(argv[i], "--in-kernel-kill") == 0) {
            g_cfg.in_kernel_kill = 1;
        } else if (strcmp(argv[i], "--no-filter") == 0) {
            g_cfg.filtering_enabled = 0;
        }
    }

    libbpf_set_print(libbpf_log_cb);
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    /* Set stdin non-blocking for live JSON control commands */
    int fl = fcntl(STDIN_FILENO, F_GETFL, 0);
    if (fl >= 0)
        fcntl(STDIN_FILENO, F_SETFL, fl | O_NONBLOCK);

    struct aegis_bpf *skel = aegis_bpf__open();
    if (!skel) {
        fprintf(stderr, "[aegis-agent] Failed to open BPF skeleton\n");
        return 1;
    }

    /* #1 Optional LSM BPF hook: disabled by default, enabled only if LSM=bpf */
    bpf_program__set_autoload(skel->progs.aegis_lsm_file_open, false);
    if (kernel_has_bpf_lsm()) {
        bpf_program__set_autoload(skel->progs.aegis_lsm_file_open, true);
        g_lsm_active = true;
    }

    if (aegis_bpf__load(skel) != 0) {
        fprintf(stderr, "[aegis-agent] Failed to load BPF object\n");
        aegis_bpf__destroy(skel);
        return 1;
    }

    /* Seed ignored_pids with self + parent so AEGIS never traces itself */
    __u32 self_pid = (__u32)getpid();
    __u32 parent_pid = (__u32)getppid();
    __u8 one = 1;
    bpf_map_update_elem(bpf_map__fd(skel->maps.ignored_pids), &self_pid, &one, BPF_ANY);
    bpf_map_update_elem(bpf_map__fd(skel->maps.ignored_pids), &parent_pid, &one, BPF_ANY);
    if (init_pid > 0)
        bpf_map_update_elem(bpf_map__fd(skel->maps.tracked_pids), &init_pid, &one, BPF_ANY);

    g_cfg.lsm_blocking = (g_cfg.in_kernel_blocking && g_lsm_active) ? 1 : 0;
    update_cfg_map(skel);
    seed_default_blocked(skel);

    /* Attach each program gracefully so kernels without CONFIG_IO_URING still run */
    if (aegis_bpf__attach(skel) != 0) {
        fprintf(stderr, "[aegis-agent] Partial attach warning; retrying core probes individually\n");
        struct bpf_program *prog;
        bpf_object__for_each_program(prog, skel->obj) {
            if (!bpf_program__autoload(prog))
                continue;
            struct bpf_link *lnk = bpf_program__attach(prog);
            if (!lnk) {
                fprintf(stderr, "[aegis-agent] Skipped unavailable probe: %s\n", bpf_program__name(prog));
                if (strcmp(bpf_program__name(prog), "aegis_lsm_file_open") == 0)
                    g_lsm_active = false;
            }
        }
    }

    struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(skel->maps.rb), handle_rb_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "[aegis-agent] Failed to initialize ring buffer\n");
        aegis_bpf__destroy(skel);
        return 1;
    }

    emit_stats(skel);

    char stdin_buf[2048] = {};
    size_t stdin_len = 0;
    time_t last_stats = time(NULL);

    while (!g_exiting) {
        int err = ring_buffer__poll(rb, 100);
        if (err == -EINTR)
            break;

        poll_stdin(skel, stdin_buf, &stdin_len, sizeof(stdin_buf));

        time_t now = time(NULL);
        if (now - last_stats >= 1) {
            emit_stats(skel);
            last_stats = now;
        }
    }

    ring_buffer__free(rb);
    aegis_bpf__destroy(skel);
    return 0;
}
