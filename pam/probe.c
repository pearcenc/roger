#include <dlfcn.h>
#include <stdio.h>

int main(int argc, char **argv)
{
    if (argc != 2)
        return 1;
    void *module = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (module == NULL) {
        fprintf(stderr, "Cannot load PAM build: %s\n", dlerror());
        return 1;
    }
    int missing = dlsym(module, "pam_sm_authenticate") == NULL ||
        dlsym(module, "pam_sm_setcred") == NULL;
    if (missing)
        fputs("PAM build lacks an authentication or credential entry point\n", stderr);
    return dlclose(module) != 0 || missing;
}
