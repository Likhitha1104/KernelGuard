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

char LICENSE[] SEC("license") = "GPL";
