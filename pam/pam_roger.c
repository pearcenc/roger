#include <errno.h>
#include <fcntl.h>
#include <paths.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/spawn.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <security/pam_appl.h>
#include <security/pam_modules.h>

#include "bundle.h"

static const char image_anchor;

static bool trusted_helper(char helper[PATH_MAX])
{
    if (!sibling_helper(&image_anchor, helper))
        return false;
    int root = open("/", O_RDONLY | O_CLOEXEC | O_DIRECTORY);
    if (root < 0)
        return false;
    int fd = open_bundle_file(root, helper, 0);
    (void)close(root);
    if (fd < 0)
        return false;
    bool compatible = matches_helper(fd, ROGER_PAM_HELPER_SHA256);
    (void)close(fd);
    return compatible;
}

static const char *item(pam_handle_t *handle, int name)
{
    const void *value = NULL;
    if (pam_get_item(handle, name, &value) != PAM_SUCCESS)
        return NULL;
    return value;
}

static int start_helper(pid_t *pid, char *helper, const char *subject, const char *invoker, const char *tty)
{
    char *const args[] = {helper, "supervise", (char *)subject,
        (char *)invoker, (char *)tty, NULL};
    char *const env[] = {"PATH=/usr/bin:/bin", "HOME=/var/empty", "LANG=C", NULL};
    posix_spawnattr_t attr;
    posix_spawn_file_actions_t files;
    int err = posix_spawnattr_init(&attr);
    if (err != 0)
        return err;
    err = posix_spawn_file_actions_init(&files);
    if (err != 0) {
        posix_spawnattr_destroy(&attr);
        return err;
    }
    sigset_t blocked, defaults;
    sigemptyset(&blocked);
    sigemptyset(&defaults);
    sigaddset(&defaults, SIGINT);
    sigaddset(&defaults, SIGHUP);
    sigaddset(&defaults, SIGTERM);
    err = posix_spawnattr_setflags(&attr,
        POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
    if (err == 0)
        err = posix_spawnattr_setsigmask(&attr, &blocked);
    if (err == 0)
        err = posix_spawnattr_setsigdefault(&attr, &defaults);
    for (int fd = 0; fd < 3 && err == 0; ++fd)
        err = posix_spawn_file_actions_addopen(&files, fd, _PATH_DEVNULL, fd == 0 ? O_RDONLY : O_WRONLY, 0);
    if (err == 0)
        err = posix_spawn(pid, helper, &files, &attr, args, env);
    posix_spawn_file_actions_destroy(&files);
    posix_spawnattr_destroy(&attr);
    return err;
}

static int wait_for_helper(pid_t pid)
{
    int status;
    const struct timespec polling = {.tv_nsec = 50000000};
    const uint64_t started = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
    for (;;) {
        pid_t waited = waitpid(pid, &status, WNOHANG);
        if (waited == pid)
            return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? PAM_SUCCESS : PAM_AUTH_ERR;
        if (waited == -1 && errno != EINTR)
            return PAM_AUTH_ERR;
        if (waited == -1 ||
            clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - started >= 305000000000ULL ||
            nanosleep(&polling, NULL) != 0)
            break;
    }

    // Cancel the supervisor and allow its own out-of-process worker to be reaped.
    (void)kill(pid, SIGTERM);
    const struct timespec interval = {.tv_nsec = 20000000};
    for (int tries = 0; tries < 100; ++tries) {
        pid_t waited = waitpid(pid, &status, WNOHANG);
        if (waited == pid || (waited == -1 && errno != EINTR))
            return PAM_AUTH_ERR;
        (void)nanosleep(&interval, NULL);
    }
    (void)kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {}
    return PAM_AUTH_ERR;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *handle, int flags, int argc, const char **argv)
{
    (void)flags;
    (void)argv;
    const char *service = item(handle, PAM_SERVICE);
    const char *subject = item(handle, PAM_USER);
    const char *invoker = item(handle, PAM_RUSER);
    const char *tty = item(handle, PAM_TTY);
    char helper[PATH_MAX];
    if (geteuid() != 0 || argc != 0 || service == NULL || strcmp(service, "roger-sudo") != 0 ||
        subject == NULL || subject[0] == '\0' || strnlen(subject, 65) > 64 ||
        invoker == NULL || invoker[0] == '\0' || strnlen(invoker, 65) > 64 ||
        (tty != NULL && strnlen(tty, 97) > 96) || !trusted_helper(helper))
        return PAM_AUTH_ERR;
    pid_t pid;
    if (start_helper(&pid, helper, subject, invoker, tty == NULL ? "" : tty) != 0)
        return PAM_AUTH_ERR;
    return wait_for_helper(pid);
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *handle, int flags, int argc, const char **argv)
{
    (void)handle;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_SUCCESS;
}
