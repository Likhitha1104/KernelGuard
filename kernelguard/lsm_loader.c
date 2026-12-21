#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <errno.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <sys/stat.h>
#include <linux/bpf.h>
#include <bpf/bpf.h>
#include "lsm_block.skel.h"

struct file_key {
    __u32 device;
    __u64 inode;
};

static volatile sig_atomic_t stop = 0;

static void handle_signal(int sig)
{
    stop = 1;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <restricted_file_path> [file_path ...]\n",
                argv[0]);
        return 1;
    }

    struct lsm_block *skel = lsm_block__open();
    if (!skel) {
        fprintf(stderr, "Failed to open LSM skeleton.\n");
        return 1;
    }

    int err = lsm_block__load(skel);
    if (err) {
        fprintf(stderr, "Failed to load LSM program: %s\n",
                strerror(-err));
        lsm_block__destroy(skel);
        return 1;
    }

    int map_fd = bpf_map__fd(skel->maps.restricted_inodes);
    __u8 blocked = 1;

    for (int i = 1; i < argc; i++) {
        struct stat st;

        if (stat(argv[i], &st) != 0) {
            fprintf(stderr, "Cannot access '%s': %s\n",
                    argv[i], strerror(errno));
            lsm_block__destroy(skel);
            return 1;
        }

        if (!S_ISREG(st.st_mode)) {
            fprintf(stderr, "Not a regular file: %s\n", argv[i]);
            lsm_block__destroy(skel);
            return 1;
        }

        if ((uint64_t)st.st_dev > UINT32_MAX) {
            fprintf(stderr,
                    "Device identifier exceeds kernel dev_t range: %s\n",
                    argv[i]);
            lsm_block__destroy(skel);
            return 1;
        }

        struct file_key key = {0};
        key.device = (__u32)st.st_dev;
        key.inode = (__u64)st.st_ino;

        if (bpf_map_update_elem(map_fd, &key, &blocked, BPF_ANY)) {
            fprintf(stderr, "Failed to register '%s': %s\n",
                    argv[i], strerror(errno));
            lsm_block__destroy(skel);
            return 1;
        }

        printf("[KernelGuard] Registered: %s\n", argv[i]);
        printf("[KernelGuard] Device: %u | Inode: %llu\n",
               key.device, (unsigned long long)key.inode);
    }

    err = lsm_block__attach(skel);
    if (err) {
        fprintf(stderr, "Failed to attach LSM program: %s\n",
                strerror(-err));
        lsm_block__destroy(skel);
        return 1;
    }

    printf("\n[KernelGuard] LSM blocking active for %d file(s).\n",
           argc - 1);
    printf("[KernelGuard] Press Ctrl+C to stop.\n");
    fflush(stdout);

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    while (!stop)
        sleep(1);

    printf("\n[KernelGuard] Detaching LSM program.\n");
    lsm_block__destroy(skel);

    return 0;
}
