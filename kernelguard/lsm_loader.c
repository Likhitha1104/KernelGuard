#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <errno.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <limits.h>
#include <ctype.h>
#include <inttypes.h>
#include <arpa/inet.h>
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

struct process_key {
    __u32 tgid;
    __u64 start_time_ticks;
};

struct authorization_key {
    struct process_key target;
    struct process_key sender;
};

struct network_key {
    __u32 destination_ip;
    __u16 destination_port;
};

static volatile sig_atomic_t stop = 0;

static void handle_signal(int sig)
{
    (void)sig;
    stop = 1;
}


static int get_process_key(pid_t pid, struct process_key *key)
{
    char stat_path[64];
    char buffer[4096];

    if (pid <= 0 || !key)
        return -1;

    snprintf(stat_path, sizeof(stat_path), "/proc/%d/stat", pid);

    FILE *file = fopen(stat_path, "r");
    if (!file)
        return -1;

    if (!fgets(buffer, sizeof(buffer), file)) {
        fclose(file);
        return -1;
    }
    fclose(file);

    char *comm_end = strrchr(buffer, ')');
    if (!comm_end || comm_end[1] != ' ')
        return -1;

    char *saveptr = NULL;
    char *token = strtok_r(comm_end + 2, " ", &saveptr);

    /* The first token after comm is field 3; starttime is field 22. */
    for (int field = 3; field <= 22; field++) {
        if (!token)
            return -1;

        if (field == 22) {
            errno = 0;
            char *end = NULL;
            unsigned long long ticks = strtoull(token, &end, 10);

            if (errno || end == token || (*end != '\n' && *end != '\0'))
                return -1;

            key->tgid = (__u32)pid;
            key->start_time_ticks = (__u64)ticks;
            return 0;
        }

        token = strtok_r(NULL, " ", &saveptr);
    }

    return -1;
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


static int parse_pid(const char *text, pid_t *pid)
{
    char *end = NULL;
    long value;

    if (!text || !*text || !pid)
        return -1;

    errno = 0;
    value = strtol(text, &end, 10);

    if (errno || end == text || *end != '\0' ||
        value <= 0 || value > INT_MAX)
        return -1;

    *pid = (pid_t)value;
    return 0;
}

static int register_protected_process(int map_fd, pid_t pid)
{
    struct process_key key = {0};

    if (get_process_key(pid, &key) != 0) {
        fprintf(stderr, "[KernelGuard] Cannot identify process PID=%d\n", pid);
        return -1;
    }

    __u8 enabled = 1;

    if (bpf_map_update_elem(map_fd, &key, &enabled, BPF_ANY) != 0) {
        fprintf(stderr, "[KernelGuard] Protection registration failed for PID=%d: %s\n",
                pid, strerror(errno));
        return -1;
    }

    printf("[KernelGuard] Protected process PID=%d\n", pid);
    fflush(stdout);
    return 0;
}

static int register_authorized_sender(int map_fd, pid_t target_pid,
                                      pid_t sender_pid)
{
    struct authorization_key key = {0};

    if (get_process_key(target_pid, &key.target) != 0) {
        fprintf(stderr, "[KernelGuard] Cannot identify target PID=%d\n",
                target_pid);
        return -1;
    }

    if (get_process_key(sender_pid, &key.sender) != 0) {
        fprintf(stderr, "[KernelGuard] Cannot identify sender PID=%d\n",
                sender_pid);
        return -1;
    }

    __u8 enabled = 1;

    if (bpf_map_update_elem(map_fd, &key, &enabled, BPF_ANY) != 0) {
        fprintf(stderr,
                "[KernelGuard] Sender authorization failed (target=%d, sender=%d): %s\n",
                target_pid, sender_pid, strerror(errno));
        return -1;
    }

    printf("[KernelGuard] Authorized sender PID=%d for protected PID=%d\n",
           sender_pid, target_pid);
    fflush(stdout);
    return 0;
}

static int register_network_destination(int map_fd,
                                        const char *ip_text,
                                        const char *port_text)
{
    struct network_key key = {0};
    char *end = NULL;

    if (!ip_text || !port_text ||
        inet_pton(AF_INET, ip_text, &key.destination_ip) != 1) {
        fprintf(stderr, "[KernelGuard] Invalid IPv4 destination: %s\n",
                ip_text ? ip_text : "(null)");
        return -1;
    }

    errno = 0;
    unsigned long port = strtoul(port_text, &end, 10);

    if (errno || end == port_text || *end != '\0' || port > 65535) {
        fprintf(stderr, "[KernelGuard] Invalid destination port: %s\n",
                port_text);
        return -1;
    }

    key.destination_port = htons((uint16_t)port);

    __u8 enabled = 1;

    if (bpf_map_update_elem(map_fd, &key, &enabled, BPF_ANY) != 0) {
        fprintf(stderr,
                "[KernelGuard] Network restriction registration failed: %s\n",
                strerror(errno));
        return -1;
    }

    printf("[KernelGuard] Blocked TCP destination %s:%lu%s\n",
           ip_text, port, port == 0 ? " (all ports)" : "");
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

static void handle_client(int client_fd, int file_map_fd, int dir_map_fd,
                          int protected_map_fd, int authorized_map_fd,
                          int network_map_fd)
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
        if (strncmp(request, "D:", 2) == 0 && request[2] != '\0') {
            success = register_directory(dir_map_fd, request + 2) == 0;
        } else if (strncmp(request, "P:", 2) == 0) {
            pid_t pid;
            if (parse_pid(request + 2, &pid) == 0)
                success = register_protected_process(protected_map_fd, pid) == 0;
        } else if (strncmp(request, "N:", 2) == 0) {
            char *separator = strchr(request + 2, ':');

            if (separator) {
                *separator = '\0';
                if (separator[1] != '\0' &&
                    strchr(separator + 1, ':') == NULL)
                    success = register_network_destination(
                        network_map_fd, request + 2, separator + 1) == 0;
            }
        } else if (strncmp(request, "A:", 2) == 0) {
            char *separator = strchr(request + 2, ':');
            pid_t target_pid, sender_pid;

            if (separator) {
                *separator = '\0';
                if (parse_pid(request + 2, &target_pid) == 0 &&
                    parse_pid(separator + 1, &sender_pid) == 0)
                    success = register_authorized_sender(
                        authorized_map_fd, target_pid, sender_pid) == 0;
            }
        } else {
            success = register_file(file_map_fd, request) == 0;
        }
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
    int protected_map_fd = bpf_map__fd(skel->maps.protected_processes);
    int authorized_map_fd = bpf_map__fd(skel->maps.authorized_senders);
    int network_map_fd = bpf_map__fd(skel->maps.restricted_connections);

    if (map_fd < 0 || dir_map_fd < 0 ||
        protected_map_fd < 0 || authorized_map_fd < 0 ||
        network_map_fd < 0) {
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

        handle_client(client_fd, map_fd, dir_map_fd,
                      protected_map_fd, authorized_map_fd,
                      network_map_fd);
        close(client_fd);
    }

    printf("\n[KernelGuard] Detaching LSM program.\n");

    close(server_fd);
    unlink(SOCKET_PATH);
    lsm_block__destroy(skel);

    return 0;
}
