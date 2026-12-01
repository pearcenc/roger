#include "wait.h"

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

bool wait_for_helper(pid_t pid)
{
    int status;
    const struct timespec polling = {.tv_nsec = 50000000};
    const uint64_t started = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
    for (;;) {
        pid_t waited = waitpid(pid, &status, WNOHANG);
        if (waited == pid)
            return WIFEXITED(status) && WEXITSTATUS(status) == 0;
        if (waited == -1 && errno != EINTR)
            return false;
        if (waited == -1)
            continue;
        if (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - started >= 305000000000ULL)
            break;
        if (nanosleep(&polling, NULL) != 0 && errno != EINTR)
            break;
    }

    // Cancel the supervisor and allow its own out-of-process worker to be reaped.
    (void)kill(pid, SIGTERM);
    const struct timespec interval = {.tv_nsec = 20000000};
    for (int tries = 0; tries < 100; ++tries) {
        pid_t waited = waitpid(pid, &status, WNOHANG);
        if (waited == pid || (waited == -1 && errno != EINTR))
            return false;
        (void)nanosleep(&interval, NULL);
    }
    (void)kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {}
    return false;
}
