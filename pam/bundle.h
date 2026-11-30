#ifndef ROGER_PAM_BUNDLE_H
#define ROGER_PAM_BUNDLE_H

#include <stdbool.h>
#include <limits.h>
#include <sys/types.h>

bool sibling_helper(const void *module_address, char helper[PATH_MAX]);
bool protected_bundle_mode(mode_t mode, mode_t type);
int open_bundle_file(int root, const char *path, uid_t owner);
bool matches_helper(int fd, const char *digest);

#endif
