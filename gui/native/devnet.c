#define _POSIX_C_SOURCE 200809L
#include "devnet.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static void pause_poll(void)
{
    struct timespec delay = {0, 50000000};
    while (nanosleep(&delay, &delay) < 0 && errno == EINTR) {}
}

static int running(ScrupleDevnet *node)
{
    if (node->pid <= 0) return 0;
    pid_t rc;
    do { rc = waitpid(node->pid, NULL, WNOHANG); } while (rc < 0 && errno == EINTR);
    if (!rc) return 1;
    if (rc == node->pid || errno == ECHILD) node->pid = -1;
    return 0;
}

int scruple_devnet_stop(ScrupleDevnet *node)
{
    if (!running(node)) return node->pid <= 0;
    if (kill(node->pid, SIGTERM) < 0 && errno != ESRCH) return 0;
    for (unsigned i = 0; i < 60; ++i) {
        if (!running(node)) return node->pid <= 0;
        pause_poll();
    }
    if (kill(node->pid, SIGKILL) < 0 && errno != ESRCH) return 0;
    pid_t rc;
    do { rc = waitpid(node->pid, NULL, 0); } while (rc < 0 && errno == EINTR);
    if (rc != node->pid && errno != ECHILD) return 0;
    node->pid = -1;
    return 1;
}

static int ready(ScrupleDevnet *node, int fd)
{
    static const char marker[] = "RPC listening on 127.0.0.1:";
    struct stat st;
    if (lstat(node->cookie, &st) < 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 0777) != 0600 || st.st_size <= 0) return 0;
    char log[4096];
    ssize_t size = pread(fd, log, sizeof log - 1, 0);
    if (size <= 0) return 0;
    log[size] = 0;
    const char *line = strstr(log, marker);
    if (!line || (line != log && line[-1] != '\n')) return 0;
    line += sizeof marker - 1;
    if (*line < '1' || *line > '9') return 0;
    unsigned port = 0;
    while (*line >= '0' && *line <= '9') {
        port = port * 10 + (unsigned)(*line++ - '0');
        if (port > 65535) return 0;
    }
    if (*line != '.' || line[1] != '\n') return 0;
    int n = snprintf(node->endpoint, sizeof node->endpoint, "127.0.0.1:%u", port);
    return n > 0 && (size_t)n < sizeof node->endpoint;
}

int scruple_devnet_start(ScrupleDevnet *node, const char *binary)
{
    *node = (ScrupleDevnet){.pid = -1};
    if (!binary || !strchr(binary, '/')) return 0;
    const char *temp = getenv("TMPDIR");
    if (!temp || temp[0] != '/') temp = "/tmp";
    int n = snprintf(node->directory, sizeof node->directory, "%s/scruple-gui-XXXXXX", temp);
    if (n < 0 || (size_t)n >= sizeof node->directory || !mkdtemp(node->directory)) return 0;
    n = snprintf(node->cookie, sizeof node->cookie, "%s/.cookie", node->directory);
    if (n < 0 || (size_t)n >= sizeof node->cookie) return 0;
    char path[4096];
    n = snprintf(path, sizeof path, "%s/node.log", node->directory);
    if (n < 0 || (size_t)n >= sizeof path) return 0;
    int fd = open(path, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) return 0;
    if (fd <= STDERR_FILENO) {
        int replacement = fcntl(fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
        close(fd);
        fd = replacement;
        if (fd < 0) return 0;
    }
    posix_spawn_file_actions_t actions;
    int error = posix_spawn_file_actions_init(&actions);
    if (error) { close(fd); return 0; }
    if (!(error = posix_spawn_file_actions_adddup2(&actions, fd, STDOUT_FILENO)))
        error = posix_spawn_file_actions_adddup2(&actions, fd, STDERR_FILENO);
    char *const args[] = {(char *)binary, "node", "--network", "devnet",
        "--data-dir", node->directory, "--no-listen", "--no-dns-seeds", "--txindex",
        "--rpc", "127.0.0.1:0", NULL};
    size_t env_count = 0;
    for (; environ[env_count]; ++env_count) {}
    char **env = calloc(env_count + 1, sizeof *env);
    pid_t child;
    if (!env) error = ENOMEM;
    if (!error) {
        size_t used = 0;
        const char token_env[] =  "SCRUPLE_";
        for (size_t i = 0; i < env_count; ++i)
            if (strncmp(environ[i], token_env, sizeof token_env - 1)) env[used++] = environ[i];
        error = posix_spawn(&child, binary, &actions, NULL, args, env);
    }
    free(env);
    posix_spawn_file_actions_destroy(&actions);
    if (error) { close(fd); return 0; }
    node->pid = child;
    for (unsigned i = 0; i < 100 && running(node); ++i) {
        if (ready(node, fd)) { close(fd); return 1; }
        pause_poll();
    }
    close(fd);
    (void)scruple_devnet_stop(node);
    return 0;
}
