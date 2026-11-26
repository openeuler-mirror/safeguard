#include "common_structs.h"
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <linux/errno.h>

#define BPFCON_MAX_PROCESSES 10240

// 进程执行审计事件
struct process_exec_event {
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u8 action;  // ACTION_MONITOR 或 ACTION_BLOCK
    char nodename[NEW_UTS_LEN + 1];
    char comm[TASK_COMM_LEN];
    char parent_comm[TASK_COMM_LEN];
};

struct process_info {
    __u32 pid;
    __u32 ppid;
    char nodename[NEW_UTS_LEN + 1];
    char comm[TASK_COMM_LEN];
    char parent_comm[TASK_COMM_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u32));
} process_events SEC(".maps");

// 进程执行审计事件 ringbuf
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} process_exec_events SEC(".maps");

BPF_HASH(processes, u32, struct process_info, BPFCON_MAX_PROCESSES);

struct allowed_process_key
{
  char comm[TASK_COMM_LEN];
};

BPF_HASH(process_safeguard_config_map, u32, struct process_safeguard_config, 256);
BPF_HASH(allowed_process_list, struct allowed_process_key, u32, 1024);

static inline void get_process_info(struct process_info *info) {
    struct task_struct *current_task;
    struct uts_namespace *uts_ns;
    struct nsproxy *nsproxy;

    current_task = (struct task_struct *)bpf_get_current_task();
    info->pid = (u32)(bpf_get_current_pid_tgid() >> 32);
    info->ppid = (u32)(BPF_CORE_READ(current_task, real_parent, tgid));
    BPF_CORE_READ_INTO(&info->nodename, current_task, nsproxy, uts_ns, name.nodename);

    bpf_get_current_comm(&info->comm, sizeof(info->comm));
    struct task_struct *parent_task = BPF_CORE_READ(current_task, real_parent);
    bpf_probe_read_kernel_str(&info->parent_comm, sizeof(info->parent_comm), &parent_task->comm);
}

static __always_inline struct process_info *
add_process_to_map(struct process_info *info)
{
    bpf_map_update_elem(&processes, &info->pid, info, BPF_NOEXIST);
    struct process_info *process = bpf_map_lookup_elem(&processes, &info->pid);
    if (!process)
        return NULL;
    return process;
}

SEC("tracepoint/sched/sched_process_fork")
int BPF_PROG(restricted_process_fork, struct bpf_raw_tracepoint_args *args) {
    struct process_info info = {};
    get_process_info(&info);
    add_process_to_map(&info);
    bpf_perf_event_output(ctx, &process_events, BPF_F_CURRENT_CPU, &info, sizeof(info));
    return 0;
}

SEC("tracepoint/sched/sched_process_exec")
int BPF_PROG(restricted_process_exec, struct bpf_raw_tracepoint_args *args) {
    struct process_info info = {};
    get_process_info(&info);
    add_process_to_map(&info);
    bpf_perf_event_output(ctx, &process_events, BPF_F_CURRENT_CPU, &info, sizeof(info));
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int BPF_PROG(restricted_process_exit, struct bpf_raw_tracepoint_args *args) {

    u32 pid = (u32)(bpf_get_current_pid_tgid() >> 32);
    bpf_map_delete_elem(&processes, &pid);
    return 0;
}

// 报告进程执行事件
static __always_inline void report_process_exec_event(struct linux_binprm *bprm, __u8 action,
                                                       const struct allowed_process_key *key, int valid_name) {
    struct process_exec_event *event;

    event = bpf_ringbuf_reserve(&process_exec_events, sizeof(*event), 0);
    if (!event)
        return;

    struct task_struct *current_task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent_task = BPF_CORE_READ(current_task, real_parent);

    event->pid = (u32)(bpf_get_current_pid_tgid() >> 32);
    event->ppid = (u32)(BPF_CORE_READ(current_task, real_parent, tgid));
    event->uid = (u32)(bpf_get_current_uid_gid() & 0xffffffff);
    event->action = action;

    BPF_CORE_READ_INTO(&event->nodename, current_task, nsproxy, uts_ns, name.nodename);
    if (valid_name)
        __builtin_memcpy(event->comm, key->comm, sizeof(event->comm));
    else
        bpf_probe_read_kernel_str(event->comm, sizeof(event->comm), BPF_CORE_READ(bprm, filename));
    bpf_probe_read_kernel_str(&event->parent_comm, sizeof(event->parent_comm), &parent_task->comm);

    bpf_ringbuf_submit(event, 0);
}

// 从完整路径提取文件名；按块定位路径末尾，再反向查找最后一个斜杠。
static __always_inline int get_basename(const char *path, char *basename, size_t max_len) {
    char chunk[64];
    int end = -1;

    for (int block = 0; block < 66; block++) {
        int offset = block * 63;
        int length = bpf_probe_read_kernel_str(chunk, sizeof(chunk), path + offset);
        if (length < 1)
            return -1;
        if (length < sizeof(chunk)) {
            end = offset + length - 1;
            break;
        }
    }
    if (end < 0)
        return -1;

    // 文件系统的单个路径分量最多 255 字节。
    int start = -1;
    for (int i = 1; i <= 256; i++) {
        int pos = end - i;
        char c;
        if (pos < 0) {
            start = 0;
            break;
        }
        if (bpf_probe_read_kernel(&c, 1, path + pos) < 0)
            return -1;
        if (c == '/') {
            start = pos + 1;
            break;
        }
    }
    if (start < 0)
        return -1;
    return bpf_probe_read_kernel_str(basename, max_len, path + start) < 0 ? -1 : 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(restricted_process_bprm_check, struct linux_binprm *bprm) {
    u32 index = 0;
    struct process_safeguard_config *cfg =
        bpf_map_lookup_elem(&process_safeguard_config_map, &index);

    if (!cfg) {
        return 0;
    }

    if (cfg->target == TARGET_CONTAINER) {
        u32 current_mnt_ns = 0;
        struct task_struct *task = (struct task_struct *)bpf_get_current_task();
        if (BPF_CORE_READ_INTO(&current_mnt_ns, task, nsproxy, mnt_ns, ns.inum))
            return 0;
        if (current_mnt_ns == cfg->host_mnt_ns)
            return 0;
    }

    // 仅白名单模式检查
    if (cfg->policy != POLICY_WHITELIST) {
        return 0;
    }

    // 从完整路径提取文件名
    struct allowed_process_key key = {};
    const char *filename = BPF_CORE_READ(bprm, filename);
    int valid_name = get_basename(filename, key.comm, sizeof(key.comm)) == 0;
    u32 *allowed = valid_name ? bpf_map_lookup_elem(&allowed_process_list, &key) : NULL;
    if (allowed) {
        return 0;  // 在白名单中，允许
    }

    // 不在白名单中
    if (cfg->mode == MODE_MONITOR) {
        // monitor 模式：记录日志，不阻断
        report_process_exec_event(bprm, 0, &key, valid_name);  // ACTION_MONITOR = 0
        return 0;
    } else {
        // block 模式：记录日志并阻断
        report_process_exec_event(bprm, 1, &key, valid_name);  // ACTION_BLOCK = 1
        return -EPERM;
    }
}

char _license[] SEC("license") = "GPL";
