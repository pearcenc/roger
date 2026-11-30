#include "bundle.h"

#include <CommonCrypto/CommonDigest.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/acl.h>
#include <sys/stat.h>
#include <unistd.h>

bool sibling_helper(const void *module_address, char helper[PATH_MAX])
{
    Dl_info image;
    if (dladdr(module_address, &image) == 0 || image.dli_fname == NULL ||
        image.dli_fname[0] != '/')
        return false;
    const char *name = strrchr(image.dli_fname, '/');
    if (strcmp(name, "/pam_roger.so") != 0 || name - image.dli_fname >= PATH_MAX)
        return false;
    int length = snprintf(helper, PATH_MAX, "%.*s/roger-pam",
        (int)(name - image.dli_fname), image.dli_fname);
    return length > 0 && length < PATH_MAX;
}

bool protected_bundle_mode(mode_t mode, mode_t type)
{
    return (mode & S_IFMT) == type &&
        (mode & (S_IWGRP | S_IWOTH | S_ISUID | S_ISGID)) == 0 &&
        (type != S_IFREG || (mode & S_IXUSR) != 0);
}

static bool protected_fd(int fd, mode_t type, uid_t owner)
{
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_uid != owner || !protected_bundle_mode(st.st_mode, type))
        return false;
    // Extended ACLs can grant writes despite the ordinary mode bits.
    acl_t acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED);
    if (acl == NULL)
        return errno == ENOENT;
    acl_entry_t entry;
    bool empty = acl_get_entry(acl, ACL_FIRST_ENTRY, &entry) != 0 && errno == EINVAL;
    (void)acl_free(acl);
    return empty;
}

int open_bundle_file(int root, const char *path, uid_t owner)
{
    if (path[0] != '/' || !protected_fd(root, S_IFDIR, owner))
        return -1;
    int current = root;
    do {
        ++path;
        const char *slash = strchr(path, '/');
        size_t length = slash == NULL ? strlen(path) : (size_t)(slash - path);
        char name[NAME_MAX + 1];
        int next = -1;
        if (length != 0 && length < sizeof(name)) {
            memcpy(name, path, length);
            name[length] = '\0';
            if (strcmp(name, ".") != 0 && strcmp(name, "..") != 0) {
                int flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
                next = openat(current, name, slash == NULL ? flags : flags | O_DIRECTORY);
            }
        }
        if (current != root)
            (void)close(current);
        if (next < 0)
            return -1;
        if (!protected_fd(next, slash == NULL ? S_IFREG : S_IFDIR, owner)) {
            (void)close(next);
            return -1;
        }
        current = next;
        path = slash;
    } while (path != NULL);
    return current;
}

bool matches_helper(int fd, const char *digest)
{
    static const char hex[] = "0123456789abcdef";
    CC_SHA256_CTX sha;
    unsigned char bytes[16384], sum[CC_SHA256_DIGEST_LENGTH];
    ssize_t length;
    if (strlen(digest) != sizeof(sum) * 2 || CC_SHA256_Init(&sha) != 1)
        return false;
    while ((length = read(fd, bytes, sizeof(bytes))) > 0) {
        if (CC_SHA256_Update(&sha, bytes, (CC_LONG)length) != 1)
            return false;
    }
    if (length < 0 || CC_SHA256_Final(sum, &sha) != 1)
        return false;
    for (size_t i = 0; i < sizeof(sum); ++i) {
        if (digest[2 * i] != hex[sum[i] >> 4] || digest[2 * i + 1] != hex[sum[i] & 15])
            return false;
    }
    return true;
}
