#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define MAY_WRITE 0x2
#define EACCES 13

struct file_key {
    __u32 device;
    __u64 inode;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 128);
    __type(key, struct file_key);
    __type(value, __u8);
} restricted_inodes SEC(".maps");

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

    struct file_key key = {};
    key.device = BPF_CORE_READ(sb, s_dev);
    key.inode = BPF_CORE_READ(inode, i_ino);

    __u8 *blocked = bpf_map_lookup_elem(&restricted_inodes, &key);
    if (blocked)
        return -EACCES;

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
