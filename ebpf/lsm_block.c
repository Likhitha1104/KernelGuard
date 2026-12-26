#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define MAY_WRITE 0x2
#define EACCES 13
#define MAX_PARENT_DEPTH 32

struct file_key {
    __u32 device;
    __u64 inode;
};

#define EPERM 1
#define SIGKILL 9
#define SIGTERM 15

struct process_key {
    __u32 tgid;
    __u64 start_time_ticks;
};

struct authorization_key {
    struct process_key target;
    struct process_key sender;
};

/* IPv4 destination address and TCP port, stored in network byte order. */
struct network_key {
    __u32 destination_ip;
    __u16 destination_port;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, struct network_key);
    __type(value, __u8);
} restricted_connections SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 128);
    __type(key, struct process_key);
    __type(value, __u8);
} protected_processes SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, struct authorization_key);
    __type(value, __u8);
} authorized_senders SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 128);
    __type(key, struct file_key);
    __type(value, __u8);
} restricted_inodes SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 128);
    __type(key, struct file_key);
    __type(value, __u8);
} restricted_dirs SEC(".maps");

SEC("lsm/socket_connect")
int BPF_PROG(block_restricted_connection,
             struct socket *socket,
             struct sockaddr *address,
             int addrlen,
             int ret)
{
    if (ret != 0)
        return ret;

    if (!socket || !address ||
        addrlen < sizeof(struct sockaddr_in))
        return 0;

    struct sock *sk = BPF_CORE_READ(socket, sk);
    if (!sk)
        return 0;

    if (BPF_CORE_READ(sk, sk_protocol) != 6)
        return 0;

    struct sockaddr_in destination = {};

    /* socket_connect receives a kernel-space sockaddr. */
    if (bpf_probe_read_kernel(
            &destination, sizeof(destination), address) != 0)
        return 0;

    if (destination.sin_family != 2)
        return 0;

    struct network_key key = {
        .destination_ip = destination.sin_addr.s_addr,
        .destination_port = destination.sin_port,
    };

    __u8 *blocked =
        bpf_map_lookup_elem(&restricted_connections, &key);

    if (blocked)
        return -EPERM;

    /* Port zero is the wildcard entry for this IPv4 address. */
    key.destination_port = 0;

    blocked = bpf_map_lookup_elem(&restricted_connections, &key);

    if (blocked)
        return -EPERM;

    return 0;
}

SEC("lsm/file_permission")
int BPF_PROG(block_restricted_write,
             struct file *file,
             int mask,
             int ret)
{
    if (ret != 0)
        return ret;

    if (!(mask & MAY_WRITE))
        return 0;

    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode)
        return 0;

    struct super_block *sb = BPF_CORE_READ(inode, i_sb);
    if (!sb)
        return 0;

    struct file_key file_key = {};
    file_key.device = BPF_CORE_READ(sb, s_dev);
    file_key.inode = BPF_CORE_READ(inode, i_ino);

    __u8 *blocked_file =
        bpf_map_lookup_elem(&restricted_inodes, &file_key);

    if (blocked_file)
        return -EACCES;

    struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);

    if (!dentry)
        return 0;

#pragma unroll
    for (int depth = 0; depth < MAX_PARENT_DEPTH; depth++) {
        struct inode *parent_inode = BPF_CORE_READ(dentry, d_inode);

        if (parent_inode) {
            struct super_block *parent_sb =
                BPF_CORE_READ(parent_inode, i_sb);

            if (parent_sb) {
                struct file_key dir_key = {};
                dir_key.device = BPF_CORE_READ(parent_sb, s_dev);
                dir_key.inode = BPF_CORE_READ(parent_inode, i_ino);

                __u8 *blocked_dir =
                    bpf_map_lookup_elem(&restricted_dirs, &dir_key);

                if (blocked_dir)
                    return -EACCES;
            }
        }

        struct dentry *parent = BPF_CORE_READ(dentry, d_parent);

        if (!parent || parent == dentry)
            break;

        dentry = parent;
    }

    return 0;
}


/*
 * Find a process PID in a particular PID namespace.
 * Linux limits PID namespace nesting to 32 levels.
 */
static __always_inline int get_pid_in_namespace(
    struct pid *pid,
    struct pid_namespace *ns,
    __u32 *nr)
{
    if (!pid || !ns || !nr)
        return 0;

    __u32 level = BPF_CORE_READ(pid, level);

#pragma unroll
    for (int i = 0; i < 33; i++) {
        if ((__u32)i > level)
            break;

        struct pid_namespace *entry_ns =
            BPF_CORE_READ(pid, numbers[i].ns);

        if (entry_ns == ns) {
            int entry_nr = BPF_CORE_READ(pid, numbers[i].nr);

            if (entry_nr <= 0)
                return 0;

            *nr = (__u32)entry_nr;
            return 1;
        }
    }

    return 0;
}

SEC("lsm/task_kill")
int BPF_PROG(protect_process_termination,
             struct task_struct *target,
             struct kernel_siginfo *info,
             int sig,
             const struct cred *cred,
             int ret)
{
    if (ret != 0)
        return ret;

    if (sig != SIGTERM && sig != SIGKILL)
        return 0;

    /* Root retains an emergency override. */
    __u64 uid_gid = bpf_get_current_uid_gid();
    if ((__u32)uid_gid == 0)
        return 0;

    struct task_struct *target_leader =
        BPF_CORE_READ(target, group_leader);

    struct task_struct *sender =
        (struct task_struct *)bpf_get_current_task_btf();

    if (!target_leader || !sender)
        return 0;

    struct task_struct *sender_leader =
        BPF_CORE_READ(sender, group_leader);

    if (!sender_leader)
        return 0;

    struct pid *target_pid =
        BPF_CORE_READ(target_leader, thread_pid);

    struct pid *sender_pid =
        BPF_CORE_READ(sender_leader, thread_pid);

    if (!target_pid || !sender_pid)
        return 0;

    __u32 sender_level = BPF_CORE_READ(sender_pid, level);

    if (sender_level >= 33)
        return 0;

    struct pid_namespace *sender_ns =
        BPF_CORE_READ(sender_pid, numbers[sender_level].ns);

    if (!sender_ns)
        return 0;

    struct process_key target_key = {};
    struct process_key sender_key = {};

    if (!get_pid_in_namespace(target_pid, sender_ns,
                              &target_key.tgid))
        return 0;

    if (!get_pid_in_namespace(sender_pid, sender_ns,
                              &sender_key.tgid))
        return 0;

    target_key.start_time_ticks =
        BPF_CORE_READ(target_leader, start_boottime) / 10000000ULL;

    sender_key.start_time_ticks =
        BPF_CORE_READ(sender_leader, start_boottime) / 10000000ULL;

    __u8 *protected =
        bpf_map_lookup_elem(&protected_processes, &target_key);

    if (!protected)
        return 0;

    struct authorization_key auth_key = {};
    auth_key.target = target_key;
    auth_key.sender = sender_key;

    __u8 *authorized =
        bpf_map_lookup_elem(&authorized_senders, &auth_key);

    if (authorized)
        return 0;

    return -EPERM;
}

char LICENSE[] SEC("license") = "GPL";
