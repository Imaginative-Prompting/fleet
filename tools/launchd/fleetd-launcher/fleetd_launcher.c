/*
 * Fleetd.app Mach-O supervisor launcher (com.imaginativeprompting.fleetd).
 *
 * Stays alive as the parent process under launchd so macOS TCC attributes
 * `Fleetd.app`'s Full Disk Access grant as the Responsible Process for
 * `python3 -m fleetd.server` (and survives both fleet-deck code changes and
 * `brew upgrade python@3.14` without ever needing to rebuild or re-sign).
 *
 * Zero third-party dependencies; compile with:
 *   /usr/bin/clang -O2 -Wall -Wextra -Werror -arch arm64 fleetd_launcher.c -o Fleetd
 */
#include <errno.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static volatile sig_atomic_t g_child_pid = 0;

static void forward_signal(int sig) {
    pid_t pid = (pid_t)g_child_pid;
    if (pid > 0) {
        /* Signal only the direct child (fleetd.server), never a process group,
         * so surviving agent pty_host sessions in their own sessions are untouched. */
        (void)kill(pid, sig);
    }
}

static void raise_nofile_limit(void) {
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0) {
        return;
    }
    const rlim_t targets[] = {8192, 4096, 2048, 1024};
    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
        rlim_t cand = targets[i];
        if (rl.rlim_cur >= cand) {
            return;
        }
        if (rl.rlim_max != RLIM_INFINITY && cand > rl.rlim_max) {
            cand = rl.rlim_max;
        }
        if (cand <= rl.rlim_cur) {
            return;
        }
        struct rlimit next = {cand, rl.rlim_max};
        if (setrlimit(RLIMIT_NOFILE, &next) == 0) {
            return;
        }
    }
}

static const char *resolve_python(void) {
    const char *env_py = getenv("FLEETD_PYTHON");
    if (env_py && env_py[0] != '\0' && access(env_py, X_OK) == 0) {
        return env_py;
    }
    const char *candidates[] = {
        "/opt/homebrew/bin/python3",
        "/usr/local/bin/python3",
        "/usr/bin/python3",
    };
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        if (access(candidates[i], X_OK) == 0) {
            return candidates[i];
        }
    }
    return NULL;
}

int main(int argc, char *argv[]) {
    raise_nofile_limit();

    const char *chdir_target = getenv("FLEETD_CHDIR");
    if (chdir_target && chdir_target[0] != '\0') {
        if (chdir(chdir_target) != 0) {
            fprintf(stderr, "[Fleetd] chdir(%s) failed: %s\n", chdir_target, strerror(errno));
            fflush(stderr);
        }
    }

    const char *python_bin = resolve_python();
    if (!python_bin) {
        fprintf(stderr, "[Fleetd] no executable python3 found\n");
        return 127;
    }

    char **child_argv = NULL;
    if (argc > 1) {
        child_argv = calloc((size_t)argc + 1, sizeof(char *));
        if (!child_argv) {
            fprintf(stderr, "[Fleetd] out of memory\n");
            return 1;
        }
        child_argv[0] = (char *)python_bin;
        for (int i = 1; i < argc; i++) {
            child_argv[i] = argv[i];
        }
        child_argv[argc] = NULL;
    } else {
        child_argv = calloc(5, sizeof(char *));
        if (!child_argv) {
            fprintf(stderr, "[Fleetd] out of memory\n");
            return 1;
        }
        child_argv[0] = (char *)python_bin;
        child_argv[1] = (char *)"-m";
        child_argv[2] = (char *)"fleetd.server";
        child_argv[3] = (char *)"7399";
        child_argv[4] = NULL;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = forward_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGHUP, &sa, NULL);

    pid_t pid = 0;
    int rc = posix_spawn(&pid, python_bin, NULL, NULL, child_argv, environ);
    free(child_argv);
    if (rc != 0) {
        fprintf(stderr, "[Fleetd] posix_spawn(%s) failed: %s\n", python_bin, strerror(rc));
        return 127;
    }
    g_child_pid = (sig_atomic_t)pid;

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno == EINTR) {
            continue;
        }
        fprintf(stderr, "[Fleetd] waitpid(%d) failed: %s\n", (int)pid, strerror(errno));
        return 1;
    }
    g_child_pid = 0;

    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }
    return 1;
}
