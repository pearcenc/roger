#include "bundle.h"

#include <fcntl.h>
#include <membership.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/acl.h>
#include <sys/stat.h>
#include <unistd.h>

static const char original[] =
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
static const char upgraded[] =
    "cb8379ac2098aa165029e3938a51da0bcecfc008fd6795f401178647f96c5b34";

static void expect(bool ok, const char *label)
{
    if (!ok) {
        fprintf(stderr, "PAM bundle check failed: %s\n", label);
        exit(1);
    }
}

static void write_file(const char *path, const char *content)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    expect(fd >= 0 && write(fd, content, 3) == 3 && close(fd) == 0, "fixture file");
}

static bool accepts(int root, const char *path, uid_t owner, const char *digest)
{
    int fd = open_bundle_file(root, path, owner);
    if (fd < 0)
        return false;
    bool matched = matches_helper(fd, digest);
    expect(close(fd) == 0, "close fixture");
    return matched;
}

static void check_acl(int root, const char *path, uid_t owner)
{
    int fd = open(path + 1, O_RDONLY);
    acl_t acl = acl_init(1);
    acl_entry_t entry;
    acl_permset_t permissions;
    uuid_t principal;
    expect(fd >= 0 && acl != NULL && mbr_uid_to_uuid(owner, principal) == 0 &&
        acl_create_entry(&acl, &entry) == 0 &&
        acl_set_tag_type(entry, ACL_EXTENDED_ALLOW) == 0 &&
        acl_set_qualifier(entry, principal) == 0 &&
        acl_get_permset(entry, &permissions) == 0 &&
        acl_add_perm(permissions, ACL_WRITE_DATA) == 0 &&
        acl_set_fd_np(fd, acl, ACL_TYPE_EXTENDED) == 0, "add fixture ACL");
    expect(!accepts(root, path, owner, original), "extended ACL");
    expect(acl_free(acl) == 0 && close(fd) == 0 && unlink(path + 1) == 0, "remove ACL fixture");
}

int main(int argc, char **argv)
{
    expect(argc == 2 && chdir(argv[1]) == 0, "fixture directory");
    int root = open(".", O_RDONLY | O_DIRECTORY);
    expect(root >= 0, "open fixture root");
    uid_t owner = geteuid();
    const char *helper = "/traditional/roger-pam";
    expect(mkdir("traditional", 0755) == 0 && mkdir("versioned", 0755) == 0, "package directories");
    write_file("traditional/roger-pam", "abc");
    write_file("versioned/roger-pam", "def");
    expect(chmod("versioned/roger-pam", 0555) == 0 && chmod("versioned", 0555) == 0,
        "read-only package fixture");
    expect(accepts(root, helper, owner, original), "traditional package");
    expect(accepts(root, "/versioned/roger-pam", owner, upgraded), "read-only package");
    expect(!accepts(root, "/versioned/roger-pam", owner, original), "old module with new helper");
    expect(!accepts(root, helper, owner, upgraded), "new module with old helper");
    expect(!accepts(root, helper, owner + 1, original), "wrong owner");
    expect(!accepts(root, "traditional/roger-pam", owner, original), "relative path");
    expect(!accepts(root, "/traditional/../traditional/roger-pam", owner, original), "dot component");
    expect(symlink("traditional", "linked") == 0 &&
        !accepts(root, "/linked/roger-pam", owner, original), "intermediate symlink");
    expect(mkdir("alias", 0755) == 0 && symlink("../traditional/roger-pam", "alias/roger-pam") == 0 &&
        !accepts(root, "/alias/roger-pam", owner, original), "helper symlink");
    expect(chmod("traditional", 0775) == 0 &&
        !accepts(root, helper, owner, original), "group-writable ancestor");
    expect(chmod("traditional", 0755) == 0, "restore ancestor mode");
    expect(!protected_bundle_mode(S_IFREG | 04755, S_IFREG), "setuid helper");
    expect(!protected_bundle_mode(S_IFREG | 02755, S_IFREG), "setgid helper");
    const mode_t invalid_modes[] = {0775, 0757, 0644};
    for (size_t i = 0; i < sizeof(invalid_modes) / sizeof(invalid_modes[0]); ++i) {
        expect(chmod("traditional/roger-pam", invalid_modes[i]) == 0 &&
            !accepts(root, helper, owner, original), "unsafe helper mode");
    }
    expect(chmod("traditional/roger-pam", 0755) == 0, "restore helper mode");
    check_acl(root, helper, owner);
    write_file("traditional/roger-pam", "def");
    expect(!accepts(root, helper, owner, original), "replaced helper does not match digest");
    write_file("traditional/roger-pam", "abc");
    expect(accepts(root, helper, owner, original), "matching rollback bundle");
    expect(chmod("versioned", 0755) == 0 && close(root) == 0, "restore fixture permissions");
    return 0;
}
