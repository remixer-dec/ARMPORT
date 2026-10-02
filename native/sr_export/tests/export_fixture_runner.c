#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct fake_buffer {
    uint8_t bytes[16];
};

static void *fake_address(void *env, void *object) {
    (void)env;
    return ((struct fake_buffer *)object)->bytes;
}

static int64_t fake_capacity(void *env, void *object) {
    (void)env;
    (void)object;
    return 16;
}

static void fail(const char *message) {
    fprintf(stderr, "SR-D5 fixture: %s\n", message);
    exit(1);
}

int main(int argc, char **argv) {
    if (argc != 2 || chdir(argv[1]) != 0) fail("cannot enter link directory");
    void *fmod = dlopen("./libfmodex.so", RTLD_NOW | RTLD_GLOBAL);
    if (fmod == NULL) fail(dlerror());
    void *mb = dlopen("./libMBExpMobile.so", RTLD_NOW | RTLD_LOCAL);
    if (mb == NULL) fail(dlerror());
    typedef int32_t (*info_fn)(void *, void *, int32_t);
    typedef int32_t (*process_fn)(void *, void *, void *);
    typedef void (*activity_fn)(void *, void *, size_t);
    typedef uint32_t (*mask_fn)(void);
    info_fn info;
    process_fn process;
    activity_fn activity;
    mask_fn mask;
    *(void **)(&info) = dlsym(fmod, "Java_org_fmod_FMODAudioDevice_fmodGetInfo");
    *(void **)(&process) = dlsym(fmod, "Java_org_fmod_FMODAudioDevice_fmodProcess");
    *(void **)(&activity) = dlsym(mb, "ANativeActivity_onCreate");
    *(void **)(&mask) = dlsym(fmod, "sr_d5_fixture_mask");
    if (info == NULL || process == NULL || activity == NULL || mask == NULL)
        fail("required export is absent");
    void *table[232] = {0};
    table[230] = (void *)fake_address;
    table[231] = (void *)fake_capacity;
    void **table_pointer = table;
    void *env = &table_pointer;
    struct fake_buffer buffer = {{0x31}};
    uint8_t activity_bytes[72] = {1};
    if (info(env, &buffer, 7) != 107) fail("info did not reach translated code");
    if (process(env, &buffer, &buffer) != 202 || buffer.bytes[0] != (0x31 ^ 0x5a))
        fail("process did not reach translated code");
    activity(activity_bytes, NULL, 0);
    if (mask() != 7U) fail("not every export was entered");
    puts("SR-D5 export gate PASS: exports=3 jni=2 activity=1");
    return 0;
}
