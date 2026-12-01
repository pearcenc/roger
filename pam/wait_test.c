#include "wait.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void expect(bool ok, const char *label)
{
    if (!ok) {
        fprintf(stderr, "PAM helper wait check failed: %s\n", label);
        exit(1);
    }
}

static void child_signal(int signal_number)
{
    (void)signal_number;
}

static void sleep_milliseconds(long milliseconds)
{
    const struct timespec delay = {
        .tv_sec = milliseconds / 1000,
        .tv_nsec = milliseconds % 1000 * 1000000,
    };
    (void)nanosleep(&delay, NULL);
}

static bool wait_for_exit_after(int status, long milliseconds)
{
    pid_t pid = fork();
    expect(pid >= 0, "fork");
    if (pid == 0) {
        sleep_milliseconds(milliseconds);
        _exit(status);
    }
    return wait_for_helper(pid);
}

static bool wait_for_interrupted_success(void)
{
    pid_t target = fork();
    expect(target >= 0, "target fork");
    if (target == 0) {
        sleep_milliseconds(200);
        _exit(0);
    }
    pid_t interrupter = fork();
    expect(interrupter >= 0, "interrupter fork");
    if (interrupter == 0) {
        sleep_milliseconds(10);
        _exit(0);
    }
    bool accepted = wait_for_helper(target);
    int status;
    pid_t waited;
    do {
        waited = waitpid(interrupter, &status, 0);
    } while (waited == -1 && errno == EINTR);
    expect(waited == interrupter && WIFEXITED(status) && WEXITSTATUS(status) == 0,
        "interrupter exit");
    return accepted;
}

int main(void)
{
    struct sigaction action = {.sa_handler = child_signal};
    expect(sigemptyset(&action.sa_mask) == 0 && sigaction(SIGCHLD, &action, NULL) == 0,
        "SIGCHLD handler");
    expect(wait_for_interrupted_success(), "SIGCHLD interrupted polling sleep");
    expect(!wait_for_exit_after(7, 10), "failed child");
    return 0;
}
