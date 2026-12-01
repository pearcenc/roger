#ifndef ROGER_PAM_WAIT_H
#define ROGER_PAM_WAIT_H

#include <stdbool.h>
#include <sys/types.h>

bool wait_for_helper(pid_t pid);

#endif
