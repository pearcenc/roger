#include "bundle.h"

#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc != 3)
        return 1;
    void *module = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (module == NULL) {
        fprintf(stderr, "Cannot load PAM build: %s\n", dlerror());
        return 1;
    }
    const void *authenticate = dlsym(module, "pam_sm_authenticate");
    char helper[PATH_MAX];
    bool valid = authenticate != NULL && dlsym(module, "pam_sm_setcred") != NULL &&
        sibling_helper(authenticate, helper) && strcmp(helper, argv[2]) == 0;
    if (!valid)
        fputs("PAM build lacks entry points or did not locate its sibling helper\n", stderr);
    return dlclose(module) != 0 || !valid;
}
