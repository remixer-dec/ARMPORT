#include "sr_marshal.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(value) do { if (!(value)) { \
    fprintf(stderr, "check failed at line %d: %s\n", __LINE__, #value); return 1; \
} } while (0)

static int logical_to_host(void *opaque, uint32_t guest, uint8_t role, uint64_t *host) {
    (void)opaque; (void)role;
    if (guest == UINT32_MAX) return EFAULT;
    *host = UINT64_C(0x100000000) + guest;
    return 0;
}

static int logical_to_guest(void *opaque, uint64_t host, uint8_t role, uint32_t *guest) {
    (void)opaque; (void)role;
    if (host < UINT64_C(0x100000000) || host > UINT64_C(0x1ffffffff)) return EFAULT;
    *guest = (uint32_t)(host - UINT64_C(0x100000000));
    return 0;
}

static const struct sr_marshal_pointer_ops pointer_ops = {
    .to_host = logical_to_host, .to_guest = logical_to_guest,
};

static void put_value(uint8_t *bytes, unsigned offset, unsigned width, uint64_t value) {
    for (unsigned index = 0; index < width; ++index)
        bytes[offset + index] = (uint8_t)(value >> (index * 8U));
}

static int test_handles(void) {
    int first = 1, second = 2;
    sr_marshal_handles_reset();
    CHECK(sr_marshal_handle_live_count() == 3);
    uint32_t file = sr_marshal_handle_create(&first, SR_HANDLE_FILE, SR_LIFETIME_OWNED);
    CHECK(file != 0 && sr_marshal_handle_resolve(file, SR_HANDLE_FILE) == &first);
    CHECK(sr_marshal_handle_resolve(file, SR_HANDLE_JOBJECT) == NULL);
    CHECK(sr_marshal_handle_release(file, SR_HANDLE_FILE) == 0);
    CHECK(sr_marshal_handle_resolve(file, SR_HANDLE_FILE) == NULL);
    uint32_t replacement = sr_marshal_handle_create(&second, SR_HANDLE_FILE, SR_LIFETIME_OWNED);
    CHECK(replacement != 0 && replacement != file);
    CHECK(sr_marshal_handle_resolve(file, SR_HANDLE_FILE) == NULL);
    CHECK(sr_marshal_handle_release(replacement, SR_HANDLE_FILE) == 0);
    /* More than one full generation cycle must not resurrect old tokens. */
    for (unsigned cycle = 0; cycle < 600; ++cycle) {
        replacement = sr_marshal_handle_create(&second, SR_HANDLE_FILE, SR_LIFETIME_OWNED);
        CHECK(replacement && replacement != file);
        CHECK(sr_marshal_handle_resolve(file, SR_HANDLE_FILE) == NULL);
        CHECK(sr_marshal_handle_release(replacement, SR_HANDLE_FILE) == 0);
    }
    CHECK(sr_marshal_stdio_handle(0) != 0 && sr_marshal_stdio_handle(1) != 0 &&
          sr_marshal_stdio_handle(2) != 0 && sr_marshal_stdio_handle(3) == 0);
    /* Repeat borrowing across callers, not merely writes to one proxy field. */
    sr_marshal_handles_reset();
    uint32_t display = sr_marshal_handle_create(&first, SR_HANDLE_EGL_DISPLAY, SR_LIFETIME_BORROWED);
    for (unsigned index = 0; index < 100000; ++index)
        CHECK(sr_marshal_handle_create(&first, SR_HANDLE_EGL_DISPLAY, SR_LIFETIME_BORROWED) == display);
    CHECK(sr_marshal_handle_live_count() == 4);
    uint32_t surface = sr_marshal_handle_create(&first, SR_HANDLE_EGL_SURFACE, SR_LIFETIME_BORROWED);
    CHECK(surface && surface != display);
    uint32_t owner = sr_marshal_handle_create(&first, SR_HANDLE_EGL_DISPLAY, SR_LIFETIME_OWNED);
    CHECK(owner && owner != display);
    CHECK(sr_marshal_handle_release(owner, SR_HANDLE_EGL_DISPLAY) == 0);
    CHECK(!sr_marshal_handle_resolve(display, SR_HANDLE_EGL_DISPLAY));
    CHECK(sr_marshal_handle_resolve(surface, SR_HANDLE_EGL_SURFACE) == &first);
    uint32_t next = sr_marshal_handle_create(&first, SR_HANDLE_EGL_DISPLAY, SR_LIFETIME_OWNED);
    CHECK(next && next != display && next != owner);
    CHECK(sr_marshal_handle_create(&first, SR_HANDLE_EGL_DISPLAY, SR_LIFETIME_BORROWED) == next);
    CHECK(sr_marshal_handle_create(stdin, SR_HANDLE_FILE, SR_LIFETIME_BORROWED) == sr_marshal_stdio_handle(0));
    CHECK(sr_marshal_handle_release(sr_marshal_stdio_handle(0), SR_HANDLE_FILE) != 0);
    /* Owning references remain distinct, including FILE resources. */
    uint32_t owned1 = sr_marshal_handle_create(&second, SR_HANDLE_FILE, SR_LIFETIME_OWNED);
    uint32_t owned2 = sr_marshal_handle_create(&second, SR_HANDLE_FILE, SR_LIFETIME_OWNED);
    CHECK(owned1 && owned2 && owned1 != owned2);
    CHECK(sr_marshal_handle_release(owned1, SR_HANDLE_FILE) == 0);
    CHECK(sr_marshal_handle_resolve(owned2, SR_HANDLE_FILE) == &second);
    return 0;
}

static int test_jni_lifetimes(void) {
    int object = 7;
    sr_marshal_local_frame_push();
    uint32_t local = sr_marshal_handle_create(&object, SR_HANDLE_JOBJECT,
                                              SR_LIFETIME_JNI_LOCAL);
    uint32_t local2 = sr_marshal_handle_create(&object, SR_HANDLE_JOBJECT, SR_LIFETIME_JNI_LOCAL);
    uint32_t global = sr_marshal_handle_global(local, SR_HANDLE_JOBJECT);
    uint32_t global2 = sr_marshal_handle_global(local, SR_HANDLE_JOBJECT);
    CHECK(local && local2 && global && global2 && local != local2 && global != global2);
    uint32_t borrow = sr_marshal_handle_create(&object, SR_HANDLE_JOBJECT, SR_LIFETIME_BORROWED);
    CHECK(borrow && borrow != local && borrow != global);
    sr_marshal_local_frame_pop();
    CHECK(sr_marshal_handle_resolve(local, SR_HANDLE_JOBJECT) == NULL);
    CHECK(sr_marshal_handle_resolve(local2, SR_HANDLE_JOBJECT) == NULL);
    CHECK(sr_marshal_handle_resolve(global, SR_HANDLE_JOBJECT) == &object);
    CHECK(sr_marshal_handle_resolve(global2, SR_HANDLE_JOBJECT) == &object);
    CHECK(sr_marshal_handle_resolve(borrow, SR_HANDLE_JOBJECT) == &object);
    CHECK(sr_marshal_handle_release(global, SR_HANDLE_JOBJECT) == 0);
    CHECK(sr_marshal_handle_resolve(global2, SR_HANDLE_JOBJECT) == &object);
    CHECK(sr_marshal_handle_resolve(borrow, SR_HANDLE_JOBJECT) == &object);
    return 0;
}

static int test_all_wide_families(void) {
    CHECK(sr_marshal_family_count() == 19);
    static const char *const names[] = {
        "ANativeActivity32", "ANativeActivityCallbacks32", "addrinfo32", "fd_set32",
        "hostent32", "iovec32", "mbstate32", "msghdr32", "passwd32", "pollfd32",
        "pthread32", "sem32", "sockaddr32", "stat32", "timespec32", "timeval32",
        "timezone32", "tm32", "utimbuf32",
    };
    for (unsigned family_index = 0; family_index < sizeof(names) / sizeof(names[0]);
         ++family_index) {
        const struct sr_marshal_family *family = sr_marshal_family_find(names[family_index]);
        CHECK(family != NULL);
        if (family->flags & SR_FAMILY_BOUNDED_COPY) {
            uint8_t source[32], host[32], roundtrip[32];
            for (unsigned index = 0; index < sizeof(source); ++index) source[index] = index;
            CHECK(sr_marshal_wide_to_host(family, source, sizeof(source), host, sizeof(host),
                                          &pointer_ops) == 0);
            CHECK(sr_marshal_wide_to_guest(family, host, sizeof(host), roundtrip,
                                           sizeof(roundtrip), &pointer_ops) == 0);
            CHECK(memcmp(source, roundtrip, sizeof(source)) == 0);
            struct sr_marshal_logical_snapshot source_logical, host_logical;
            CHECK(sr_marshal_logical_snapshot(family, 0, source, sizeof(source),
                                              &pointer_ops, &source_logical) == 0);
            CHECK(sr_marshal_logical_snapshot(family, 1, host, sizeof(host),
                                              &pointer_ops, &host_logical) == 0);
            CHECK(source_logical.field_count == host_logical.field_count);
            CHECK(memcmp(source_logical.fields, host_logical.fields,
                         source_logical.field_count * sizeof(source_logical.fields[0])) == 0);
            continue;
        }
        uint8_t source[160] = {0}, host[160] = {0}, roundtrip[160] = {0};
        if (family->flags & SR_FAMILY_OPAQUE_COPY) {
            for (unsigned index = 0; index < family->source_size; ++index)
                source[index] = (uint8_t)(index * 13U + 3U);
        } else {
            for (unsigned index = 0; index < family->field_count; ++index) {
                const struct sr_marshal_field *field = &family->fields[index];
                uint64_t value = field->role >= SR_FIELD_POINTER && field->role <= SR_FIELD_CALLBACK ?
                    UINT64_C(0x2000) + index * 0x100U : index + 1U;
                /* Guest fields sharing one host field (stat's legacy and
                 * full inode) carry one logical value. */
                for (unsigned earlier = 0; earlier < index; ++earlier)
                    if (family->fields[earlier].target_offset == field->target_offset)
                        value = earlier + 1U;
                put_value(source, field->source_offset, field->source_width, value);
            }
        }
        CHECK(sr_marshal_wide_to_host(family, source, family->source_size,
                                      host, family->target_size, &pointer_ops) == 0);
        CHECK(sr_marshal_wide_to_guest(family, host, family->target_size,
                                       roundtrip, family->source_size, &pointer_ops) == 0);
        CHECK(memcmp(source, roundtrip, family->source_size) == 0);
        struct sr_marshal_logical_snapshot source_logical, host_logical;
        CHECK(sr_marshal_logical_snapshot(family, 0, source, family->source_size,
                                          &pointer_ops, &source_logical) == 0);
        CHECK(sr_marshal_logical_snapshot(family, 1, host, family->target_size,
                                          &pointer_ops, &host_logical) == 0);
        CHECK(source_logical.field_count == host_logical.field_count);
        CHECK(memcmp(source_logical.fields, host_logical.fields,
                     source_logical.field_count * sizeof(source_logical.fields[0])) == 0);
    }
    CHECK(sr_marshal_family_find("undeclared-near-miss") == NULL);
    return 0;
}

static int test_logical_object(void) {
    const struct sr_marshal_family *family = sr_marshal_family_find("iovec32");
    uint8_t guest[8] = {0}, host[16] = {0};
    put_value(guest, 0, 4, 0x4320); put_value(guest, 4, 4, 72);
    CHECK(sr_marshal_wide_to_host(family, guest, sizeof(guest), host, sizeof(host),
                                  &pointer_ops) == 0);
    struct sr_marshal_logical_snapshot source, target;
    CHECK(sr_marshal_logical_snapshot(family, 0, guest, sizeof(guest), &pointer_ops,
                                      &source) == 0);
    CHECK(sr_marshal_logical_snapshot(family, 1, host, sizeof(host), &pointer_ops,
                                      &target) == 0);
    CHECK(source.field_count == target.field_count);
    CHECK(memcmp(source.fields, target.fields,
                 source.field_count * sizeof(source.fields[0])) == 0);
    put_value(host, 8, 8, UINT64_C(0x100000000));
    CHECK(sr_marshal_wide_to_guest(family, host, sizeof(host), guest, sizeof(guest),
                                   &pointer_ops) == EOVERFLOW);
    return 0;
}

/* A 64-bit host inode (FUSE, overlay) narrows like the kernel's stat64: the
 * legacy word keeps the low bits, the full word keeps everything. */
static int test_stat_wide_inode(void) {
    const struct sr_marshal_family *family = sr_marshal_family_find("stat32");
    uint8_t host[128] = {0}, guest[104], expected[104] = {0};
    const uint64_t inode = UINT64_C(0x123456789abcdef0);
    put_value(host, 8, 8, inode);
    memset(guest, 0xa5, sizeof(guest));
    CHECK(sr_marshal_wide_to_guest(family, host, sizeof(host), guest, sizeof(guest),
                                   &pointer_ops) == 0);
    put_value(expected, 12, 4, inode & 0xffffffffU); put_value(expected, 96, 8, inode);
    CHECK(memcmp(guest, expected, sizeof(guest)) == 0);
    struct sr_marshal_logical_snapshot source, target;
    CHECK(sr_marshal_logical_snapshot(family, 0, guest, sizeof(guest), &pointer_ops,
                                      &source) == 0);
    CHECK(sr_marshal_logical_snapshot(family, 1, host, sizeof(host), &pointer_ops,
                                      &target) == 0);
    CHECK(memcmp(source.fields, target.fields,
                 source.field_count * sizeof(source.fields[0])) == 0);
    return 0;
}

/* Time seconds outside int32 (a 1601 date from a FILETIME-zero archive, a
 * date past 2106) narrow like the kernel's stat64; nanoseconds keep the
 * signed range check. */
static int test_stat_wide_times(void) {
    const struct sr_marshal_family *family = sr_marshal_family_find("stat32");
    uint8_t host[128] = {0}, guest[104];
    const int64_t before = INT64_C(-11644473600), after = INT64_C(0x100000005);
    put_value(host, 72, 8, (uint64_t)before); put_value(host, 88, 8, (uint64_t)after);
    put_value(host, 104, 8, 7); put_value(host, 96, 8, 999999999);
    CHECK(sr_marshal_wide_to_guest(family, host, sizeof(host), guest, sizeof(guest),
                                   &pointer_ops) == 0);
    uint32_t word;
    memcpy(&word, guest + 72, 4); CHECK(word == (uint32_t)before);
    memcpy(&word, guest + 80, 4); CHECK(word == (uint32_t)after);
    memcpy(&word, guest + 88, 4); CHECK(word == 7);
    memcpy(&word, guest + 84, 4); CHECK(word == 999999999);
    put_value(host, 96, 8, UINT64_C(0x100000000));
    CHECK(sr_marshal_wide_to_guest(family, host, sizeof(host), guest, sizeof(guest),
                                   &pointer_ops) == EOVERFLOW);
    return 0;
}

static int test_jni_tables_and_direct_buffer(void) {
    uint32_t env[SR_JNI_TABLE_SLOTS] = {0};
    uint32_t vm[SR_JAVA_VM_TABLE_SLOTS] = {0};
    env[SR_JNI_SLOT_NEW_GLOBAL_REF] = 0x1010;
    env[SR_JNI_SLOT_DELETE_GLOBAL_REF] = 0x1020;
    env[SR_JNI_SLOT_DELETE_LOCAL_REF] = 0x1030;
    env[SR_JNI_SLOT_NEW_LOCAL_REF] = 0x1040;
    env[SR_JNI_SLOT_GET_DIRECT_BUFFER_ADDRESS] = 0x1230;
    vm[4] = 0x2040; vm[5] = 0x2050; vm[6] = 0x2060;
    uint8_t bytes[1024]; struct sr_jni_guest_table_layout layout;
    CHECK(sr_marshal_jni_tables(bytes, sizeof(bytes), 0x00d00000, env, vm, &layout) == 0);
    uint32_t value;
    memcpy(&value, bytes, 4); CHECK(value == layout.env_table);
    static const struct { unsigned slot; uint32_t value; } census[] = {
        {SR_JNI_SLOT_NEW_GLOBAL_REF, 0x1010},
        {SR_JNI_SLOT_DELETE_GLOBAL_REF, 0x1020},
        {SR_JNI_SLOT_DELETE_LOCAL_REF, 0x1030},
        {SR_JNI_SLOT_NEW_LOCAL_REF, 0x1040},
        {SR_JNI_SLOT_GET_DIRECT_BUFFER_ADDRESS, 0x1230},
    };
    for (unsigned index = 0; index < sizeof(census) / sizeof(census[0]); ++index) {
        memcpy(&value, bytes + 8 + 4 * census[index].slot, 4);
        CHECK(value == census[index].value);
    }

    uint8_t host[16], staging[16];
    for (unsigned index = 0; index < sizeof(host); ++index) host[index] = (uint8_t)index;
    struct sr_marshal_direct_buffer buffer;
    CHECK(sr_marshal_direct_buffer_begin(&buffer, host, sizeof(host), staging,
                                         sizeof(staging), 1, 1) == 0);
    CHECK(memcmp(host, staging, sizeof(host)) == 0);
    staging[7] = 0xa5;
    CHECK(sr_marshal_direct_buffer_end(&buffer) == 0 && host[7] == 0xa5);
    CHECK(sr_marshal_direct_buffer_begin(&buffer, host, sizeof(host), staging, 4, 1, 1)
          == EINVAL);
    return 0;
}

static int test_activity_callbacks(void) {
    const struct sr_marshal_family *activity = sr_marshal_family_find("ANativeActivity32");
    /* NDK ANativeActivity: sdkVersion is an int32 at 24/48, assetManager a
     * handle at 32/64, obbPath the tenth field (40/80 bytes). */
    CHECK(activity != NULL && activity->field_count == 10 &&
          activity->source_size == 40 && activity->target_size == 80);
    CHECK(activity->fields[6].source_offset == 24 &&
          activity->fields[6].role == SR_FIELD_SIGNED &&
          activity->fields[6].target_offset == 48 && activity->fields[6].target_width == 4);
    CHECK(activity->fields[8].source_offset == 32 &&
          activity->fields[8].role == SR_FIELD_HANDLE &&
          activity->fields[8].target_offset == 64 && activity->fields[8].target_width == 8);
    CHECK(activity->fields[9].source_offset == 36 && activity->fields[9].target_offset == 72);
    struct sr_activity_callback_state state = {0};
    uint32_t callbacks[SR_ACTIVITY_CALLBACK_COUNT] = {0};
    uint32_t changed;
    callbacks[2] = 0x1021; callbacks[15] = 0x2040;
    CHECK(sr_marshal_activity_callbacks_refresh(&state, callbacks, &changed) == 0);
    CHECK(changed == ((UINT32_C(1) << 2) | (UINT32_C(1) << 15)) && state.generation == 1);
    CHECK(sr_marshal_activity_callbacks_refresh(&state, callbacks, &changed) == 0);
    CHECK(changed == 0 && state.generation == 1);
    callbacks[2] = 0;
    CHECK(sr_marshal_activity_callbacks_refresh(&state, callbacks, &changed) == 0);
    CHECK(changed == (UINT32_C(1) << 2) && state.generation == 2);
    return 0;
}

int main(void) {
    CHECK(test_handles() == 0);
    CHECK(test_jni_lifetimes() == 0);
    CHECK(test_all_wide_families() == 0);
    CHECK(test_logical_object() == 0);
    CHECK(test_stat_wide_inode() == 0);
    CHECK(test_stat_wide_times() == 0);
    CHECK(test_jni_tables_and_direct_buffer() == 0);
    CHECK(test_activity_callbacks() == 0);
    puts("SR-D4 Linux marshal gate PASS");
    return 0;
}
