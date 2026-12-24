#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <errno.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <linux/bpf.h>
#include <bpf/bpf.h>
#include "lsm_block.skel.h"

#define SOCKET_PATH "/tmp/kernelguard_lsm.sock"
#define REQUEST_SIZE 4096

struct file_key {
    __u32 device;
    __u64 inode;
};

static volatile sig_atomic_t stop = 0;

static void handle_signal(int sig)
{
    (void)sig;
    stop = 1;
}

static int register_file(int map_fd, const char *path)
{
    struct stat st;

    if (stat(path, &st) != 0) {
        fprintf(stderr, "[KernelGuard] Cannot access '%s': %s\n",
                path, strerror(errno));
        return -1;
    }

    if (!S_ISREG(st.st_mode)) {
        fprintf(stderr, "[KernelGuard] Not a regular file: %s\n", path);
        return -1;
    }

    if ((uint64_t)st.st_dev > UINT32_MAX) {
        fprintf(stderr, "[KernelGuard] Unsupported device identifier: %s\n",
                path);
        return -1;
    }

    struct file_key key = {0};
    key.device = (__u32)st.st_dev;
    key.inode = (__u64)st.st_ino;

    __u8 blocked = 1;

    if (bpf_map_update_elem(map_fd, &key, &blocked, BPF_ANY) != 0) {
        fprintf(stderr, "[KernelGuard] Registration failed for '%s': %s\n",
                path, strerror(errno));
        return -1;
    }

    printf("[KernelGuard] Registered: %s\n", path);
    fflush(stdout);

    return 0;
}

static int register_directory(int map_fd, const char *path)
{
    struct stat st;

    if (stat(path, &st) != 0) {
        fprintf(stderr, "[KernelGuard] Cannot access directory '%s': %s\n",
                path, strerror(errno));
        return -1;
    }

    if (!S_ISDIR(st.st_mode)) {
        fprintf(stderr, "[KernelGuard] Not a directory: %s\n", path);
        return -1;
    }

    if ((uint64_t)st.st_dev > UINT32_MAX) {
        fprintf(stderr, "[KernelGuard] Unsupported device identifier: %s\n",
                path);
        return -1;
    }

    struct file_key key = {0};
    key.device = (__u32)st.st_dev;
    key.inode = (__u64)st.st_ino;

    __u8 blocked = 1;

    if (bpf_map_update_elem(map_fd, &key, &blocked, BPF_ANY) != 0) {
        fprintf(stderr, "[KernelGuard] Directory registration failed for '%s': %s\n",
                path, strerror(errno));
        return -1;
    }

    printf("[KernelGuard] Registered restricted directory: %s\n", path);
    fflush(stdout);

    return 0;
}

static int create_socket(void)
{
    int server_fd = socket(AF_UNIX, SOCK_STREAM, 0);

    if (server_fd < 0) {
        perror("[KernelGuard] Socket creation failed");
        return -1;
    }

    struct sockaddr_un address = {0};
    address.sun_family = AF_UNIX;
    snprintf(address.sun_path, sizeof(address.sun_path), "%s", SOCKET_PATH);

    struct stat existing;

    if (lstat(SOCKET_PATH, &existing) == 0) {
        if (!S_ISSOCK(existing.st_mode) || existing.st_uid != geteuid()) {
            fprintf(stderr,
                    "[KernelGuard] Refusing to replace existing socket path.\n");
            close(server_fd);
            return -1;
        }

        if (unlink(SOCKET_PATH) != 0) {
            perror("[KernelGuard] Cannot remove stale socket");
            close(server_fd);
            return -1;
        }
    } else if (errno != ENOENT) {
        perror("[KernelGuard] Cannot inspect socket path");
        close(server_fd);
        return -1;
    }

    if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        perror("[KernelGuard] Socket bind failed");
        close(server_fd);
        return -1;
    }

    if (chmod(SOCKET_PATH, 0600) != 0 || listen(server_fd, 8) != 0) {
        perror("[KernelGuard] Socket setup failed");
        close(server_fd);
        unlink(SOCKET_PATH);
        return -1;
    }

    return server_fd;
}

static void handle_client(int client_fd, int file_map_fd, int dir_map_fd)
{
    char request[REQUEST_SIZE];
    size_t used = 0;
    int complete = 0;
    int valid = 1;

    while (used < sizeof(request) - 1) {
        ssize_t count = recv(client_fd, request + used,
                             sizeof(request) - 1 - used, 0);

        if (count < 0) {
            if (errno == EINTR)
                continue;
            valid = 0;
            break;
        }

        if (count == 0)
            break;

        char *newline = memchr(request + used, '\n', (size_t)count);

        size_t received = newline
            ? (size_t)(newline - (request + used))
            : (size_t)count;

        if (memchr(request + used, '\0', received) != NULL) {
            valid = 0;
            break;
        }

        used += received;

        if (newline) {
            complete = 1;
            break;
        }

        used += (size_t)count - received;
    }

    request[used] = '\0';

    if (used > 0 && request[used - 1] == '\r')
        request[used - 1] = '\0';

    int success = 0;

    if (valid && complete && used > 0 && request[0] != '\0') {
        if (strncmp(request, "D:", 2) == 0 && request[2] != '\0')
            success = register_directory(dir_map_fd, request + 2) == 0;
        else
            success = register_file(file_map_fd, request) == 0;
    }

    const char *response = success ? "OK\n" : "ERROR\n";
    (void)send(client_fd, response, strlen(response), MSG_NOSIGNAL);
}

int main(int argc, char **argv)
{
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
    int dir_map_fd = bpf_map__fd(skel->maps.restricted_dirs);

    if (map_fd < 0 || dir_map_fd < 0) {
        fprintf(stderr, "[KernelGuard] Failed to access BPF maps.\n");
        lsm_block__destroy(skel);
        return 1;
    }

    for (int i = 1; i < argc; i++) {
        if (register_file(map_fd, argv[i]) != 0) {
            lsm_block__destroy(skel);
            return 1;
        }
    }

    err = lsm_block__attach(skel);

    if (err) {
        fprintf(stderr, "Failed to attach LSM program: %s\n",
                strerror(-err));
        lsm_block__destroy(skel);
        return 1;
    }

    int server_fd = create_socket();

    if (server_fd < 0) {
        lsm_block__destroy(skel);
        return 1;
    }

    struct sigaction action = {0};
    action.sa_handler = handle_signal;
    sigemptyset(&action.sa_mask);

    if (sigaction(SIGINT, &action, NULL) != 0 ||
        sigaction(SIGTERM, &action, NULL) != 0) {
        perror("[KernelGuard] Signal handler setup failed");
        close(server_fd);
        unlink(SOCKET_PATH);
        lsm_block__destroy(skel);
        return 1;
    }

    printf("\n[KernelGuard] LSM blocking active.\n");
    printf("[KernelGuard] Registered startup files: %d\n", argc - 1);
    printf("[KernelGuard] Registration socket: %s\n", SOCKET_PATH);
    printf("[KernelGuard] Press Ctrl+C to stop.\n");
    fflush(stdout);

    while (!stop) {
        int client_fd = accept(server_fd, NULL, NULL);

        if (client_fd < 0) {
            if (errno == EINTR)
                continue;

            if (!stop)
                perror("[KernelGuard] Socket accept failed");

            break;
        }

        handle_client(client_fd, map_fd, dir_map_fd);
        close(client_fd);
    }

    printf("\n[KernelGuard] Detaching LSM program.\n");

    close(server_fd);
    unlink(SOCKET_PATH);
    lsm_block__destroy(skel);

    return 0;
}
