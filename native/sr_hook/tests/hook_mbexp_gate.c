/* SR-M1 linux-flavor gate on real recompiled MBExp functions.

   One process per scenario, so each starts from the same guest memory:
     map        every hook-map row agrees with sr_rt_guest_entry
     run NAME   run Client_network::read_player_movement_data under hook
                scenario NAME and print its results and memory hashes
     probe NAME call read_vec3 from the ARM32-convention probe under NAME
*/

#include "sr_hook.h"
#include "sr_runtime.h"

#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "CHECK failed: %s:%d: %s\n", __FILE__, __LINE__, #condition); \
        return 1; \
    } \
} while (0)

/* Real MBExp entries (guest addresses at the contract base). */
#define READ_PLAYER_MOVEMENT UINT32_C(0x100b6044) /* Client_network::read_player_movement_data(Network_buffer&) */
#define READ_TIME UINT32_C(0x100b6464)            /* Network_buffer::read_time() */
#define READ_VEC3 UINT32_C(0x100b6604)            /* Network_buffer::read_vec3(int const&, float const&, float const&) */
#define PROBE UINT32_C(0x17000000)

/* Guest scratch in the staging region. */
#define G_BUFFER UINT32_C(0x20000000)             /* Network_buffer, 0x5f4 bytes */
#define G_DATA UINT32_C(0x20001000)               /* its payload */
#define G_ARGS UINT32_C(0x20002000)               /* small argument cells */
#define G_CLIENT UINT32_C(0x20010000)             /* Client_network, zeroed */
#define G_CLIENT_BYTES UINT32_C(0x10000)
#define DATA_BYTES 2048U
#define MASK_TABLE UINT32_C(0x107b8fe0)
/* MBExp's writable segment (RELRO, data, bss) at the contract base. */
#define MBEXP_DATA UINT32_C(0x103d0a18)
#define MBEXP_DATA_BYTES UINT32_C(0x023bceb4)

extern const struct sr_runtime_tables sr_library_tables;
extern const uint8_t probe_text_begin[];
extern const uint8_t probe_text_end[];
extern const uint8_t probe_read_vec3[];
extern const uint8_t probe_read_vec3_end[];

static uint8_t probe_image[SR_WINDOW_GRANULE];
static const char *const probe_libraries[] = {"libMBExpMobile.so", "sr-m1-probe"};
static const char *const probe_dependencies[] = {"libMBExpMobile.so"};
static const struct sr_guest_range probe_ranges[] = {{PROBE, PROBE + SR_WINDOW_GRANULE}};
static struct sr_dispatch_entry probe_dispatch[1];
static struct sr_function_map_entry probe_functions[1];
static struct sr_image_descriptor probe_descriptor;
static struct sr_runtime_tables probe_tables;
static struct sr_runtime_tables workload_tables;
static struct sr_image_descriptor workload_images[1];

static int register_all(void) {
    sr_rt_log_set_level(SR_LOG_ERROR);
    /* This isolated workload seeds its own globals below and deliberately
       intercepts every import. It cannot execute process-wide constructors
       (iostream/allocator initialization requires real imported providers).
       Copy the fixture descriptors rather than disabling initialization in
       the runtime or modifying the production/generated tables. */
    CHECK(sr_library_tables.image_count == 1);
    workload_tables = sr_library_tables;
    workload_images[0] = sr_library_tables.images[0];
    workload_images[0].init_function = 0;
    workload_images[0].init_array = 0;
    workload_images[0].init_array_count = 0;
    workload_tables.images = workload_images;
    CHECK(sr_rt_register(&workload_tables) == 0);
    const intptr_t offset = probe_read_vec3 - probe_text_begin;
    probe_dispatch[0] = (struct sr_dispatch_entry){PROBE, SR_ISA_ARM, SR_DISPATCH_FUNCTION,
                                                   (int32_t)offset};
    probe_functions[0] = (struct sr_function_map_entry){
        (int32_t)offset, (uint32_t)(probe_read_vec3_end - probe_read_vec3), PROBE, 0};
    probe_descriptor = (struct sr_image_descriptor){
        .name = "sr-m1-probe", .bytes = probe_image, .byte_count = sizeof(probe_image),
        .guest_base = PROBE, .span = sizeof(probe_image)};
    probe_tables = (struct sr_runtime_tables){
        .abi_version = SR_RUNTIME_ABI_VERSION,
        .library_name = "sr-m1-probe",
        .build_id = sr_library_tables.build_id,
        .expected_library_count = 2,
        .expected_libraries = probe_libraries,
        .dependency_count = 1,
        .dependencies = probe_dependencies,
        .guest_range_count = 1,
        .guest_ranges = probe_ranges,
        .image_count = 1,
        .images = &probe_descriptor,
        .dispatch_count = 1,
        .dispatch = probe_dispatch,
        .function_map = probe_functions,
        .function_map_count = 1,
        .translated_text_size = (uint32_t)(probe_text_end - probe_text_begin),
        .host_anchor = probe_text_begin,
        .contract_id = "sr-m1-probe-v1",
    };
    CHECK(sr_rt_register(&probe_tables) == 0);
    CHECK(sr_rt_window_commit(G_BUFFER, G_CLIENT + G_CLIENT_BYTES, SR_PROT_READ_WRITE) == 0);
    return 0;
}

static uint8_t *guest(uint32_t address) {
    return (uint8_t *)sr_rt_window_base() + address;
}

static void put32(uint32_t address, uint32_t value) {
    memcpy(guest(address), &value, sizeof(value));
}

/* Every presence flag set, so every optional field is read; the field
   values vary with the xorshift stream. */
static void seed_buffer(void) {
    uint32_t state = 0x2545F491U;
    for (uint32_t index = 0; index < DATA_BYTES; ++index) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        guest(G_DATA)[index] = (uint8_t)(state | 0x81U);
    }
    memset(guest(G_BUFFER), 0, 0x600);
    put32(G_BUFFER + 0x5e8, G_DATA);          /* payload */
    put32(G_BUFFER + 0x5ec, DATA_BYTES * 8U); /* size in bits */
    put32(G_BUFFER + 0x5f0, 0);               /* read position in bits */
    memset(guest(G_CLIENT), 0, G_CLIENT_BYTES);
    /* Network_buffer's bit-mask table lives in bss and is filled by a static
       initializer, which this gate does not run (it would call imports):
       mask[n] = (1 << n) - 1. */
    for (uint32_t bits = 0; bits <= 32; ++bits) {
        put32(MASK_TABLE + 4U * bits, bits == 32 ? UINT32_MAX : (UINT32_C(1) << bits) - 1U);
    }
}

static uint64_t hash(uint32_t address, uint32_t size) {
    uint64_t value = 1469598103934665603ULL;
    for (uint32_t index = 0; index < size; ++index) {
        value ^= guest(address)[index];
        value *= 1099511628211ULL;
    }
    return value;
}

/* ---- hooks -------------------------------------------------------------- */

static sr_hook_function original_time;
static sr_hook_function original_vec3_a;
static sr_hook_function original_vec3_b;
static sr_hook_function original_movement;
static uint32_t calls_time;
static uint32_t calls_vec3_a;
static uint32_t calls_vec3_b;
static uint32_t calls_movement;
static uint32_t vec3_fifth;

static void clobber_caller_saved(void) {
    __asm__ volatile(
        "mov x15, #0x5a5a\n"
        "movi v4.16b, #0xa4\n"
        "movi v5.16b, #0xa5\n"
        "movi v6.16b, #0xa6\n"
        "movi v7.16b, #0xa7\n"
        "msr nzcv, xzr\n"
        ::: "x15", "v4", "v5", "v6", "v7", "cc");
}

static uint64_t replace_time(uint32_t r0, uint32_t r1, uint32_t r2, uint32_t r3) {
    (void)r0; (void)r1; (void)r2; (void)r3;
    ++calls_time;
    clobber_caller_saved();
    return 12345U;
}

static uint64_t chain_time(uint32_t r0, uint32_t r1, uint32_t r2, uint32_t r3) {
    ++calls_time;
    clobber_caller_saved();
    return original_time(r0, r1, r2, r3);
}

static uint64_t chain_vec3_a(uint32_t r0, uint32_t r1, uint32_t r2, uint32_t r3) {
    ++calls_vec3_a;
    vec3_fifth = sr_hook_stack_argument(0);
    clobber_caller_saved();
    const uint64_t result = original_vec3_a(r0, r1, r2, r3);
    clobber_caller_saved();
    return result;
}

static uint64_t chain_vec3_b(uint32_t r0, uint32_t r1, uint32_t r2, uint32_t r3) {
    ++calls_vec3_b;
    clobber_caller_saved();
    return original_vec3_b(r0, r1, r2, r3);
}

static uint64_t chain_movement(uint32_t r0, uint32_t r1, uint32_t r2, uint32_t r3) {
    ++calls_movement;
    clobber_caller_saved();
    return original_movement(r0, r1, r2, r3);
}

static int install(const char *scenario) {
    struct sr_hook *handle = NULL;
    if (strcmp(scenario, "unhooked") == 0) return 0;
    if (strcmp(scenario, "replace_time") == 0) {
        return sr_hook_install_guest(READ_TIME, replace_time, &original_time, &handle);
    }
    if (strcmp(scenario, "chain_time") == 0) {
        return sr_hook_install_guest(READ_TIME, chain_time, &original_time, &handle);
    }
    if (strcmp(scenario, "chain_vec3") == 0) {
        return sr_hook_install_guest(READ_VEC3, chain_vec3_a, &original_vec3_a, &handle);
    }
    if (strcmp(scenario, "nested_vec3") == 0) {
        int result = sr_hook_install_guest(READ_VEC3, chain_vec3_a, &original_vec3_a, &handle);
        if (result == 0) {
            result = sr_hook_install_guest(READ_VEC3, chain_vec3_b, &original_vec3_b, &handle);
        }
        return result;
    }
    if (strcmp(scenario, "chain_all") == 0) {
        int result = sr_hook_install_guest(READ_TIME, chain_time, &original_time, &handle);
        if (result == 0) {
            result = sr_hook_install_guest(READ_VEC3, chain_vec3_a, &original_vec3_a, &handle);
        }
        if (result == 0) {
            result = sr_hook_install_guest(READ_VEC3, chain_vec3_b, &original_vec3_b, &handle);
        }
        if (result == 0) {
            result = sr_hook_install_guest(READ_PLAYER_MOVEMENT, chain_movement,
                                           &original_movement, &handle);
        }
        return result;
    }
    return -1;
}

static int run(const char *scenario) {
    CHECK(register_all() == 0);
    seed_buffer();
    CHECK(install(scenario) == 0);
    struct sr_guest_call call = {.target = READ_PLAYER_MOVEMENT,
                                 .arguments = {G_CLIENT, G_BUFFER, 0, 0}};
    const int status = sr_rt_call_guest(&call);
    const uint32_t position = *(uint32_t *)(void *)guest(G_BUFFER + 0x5f0);
    printf("status=%d r0=0x%08x r1=0x%08x position=%u client=%016llx globals=%016llx "
           "buffer=%016llx calls=%u,%u,%u,%u fifth=0x%08x\n",
           status, call.result[0], call.result[1], position,
           (unsigned long long)hash(G_CLIENT, G_CLIENT_BYTES),
           (unsigned long long)hash(MBEXP_DATA, MBEXP_DATA_BYTES),
           (unsigned long long)hash(G_BUFFER, 0x600),
           calls_time, calls_vec3_a, calls_vec3_b, calls_movement, vec3_fifth);
    struct sr_thread_context *context = sr_rt_thread_context_current();
    CHECK(context != NULL && context->shadow_stack_pointer == 0);
    return status == SR_CALL_OK ? 0 : 1;
}

static int probe(const char *scenario) {
    CHECK(register_all() == 0);
    seed_buffer();
    CHECK(install(scenario) == 0);
    const uint32_t bits = G_ARGS;
    const uint32_t min = G_ARGS + 4;
    const uint32_t sret = G_ARGS + 0x40;
    put32(bits, 16);
    const float low = -100.0f;
    const float high = 100.0f;
    memcpy(guest(min), &low, 4);
    memcpy(guest(min + 4), &high, 4);
    struct sr_guest_call call = {.target = PROBE, .arguments = {sret, G_BUFFER, bits, min}};
    const int status = sr_rt_call_guest(&call);
    float vector[3];
    memcpy(vector, guest(sret), sizeof(vector));
    printf("status=%d checksum=0x%08x vec=%a,%a,%a position=%u calls=%u,%u fifth=0x%08x\n",
           status, call.result[1], vector[0], vector[1], vector[2],
           *(uint32_t *)(void *)guest(G_BUFFER + 0x5f0), calls_vec3_a, calls_vec3_b,
           vec3_fifth);
    return status == SR_CALL_OK ? 0 : 1;
}

static int program_base(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    *(uintptr_t *)data = info->dlpi_addr;
    return 1;
}

static int map(const char *path) {
    CHECK(register_all() == 0);
    uintptr_t base = 0;
    dl_iterate_phdr(program_base, &base);
    FILE *file = fopen(path, "r");
    CHECK(file != NULL);
    unsigned guest_entry = 0;
    unsigned long long offset = 0;
    unsigned rows = 0;
    unsigned mismatches = 0;
    while (fscanf(file, "%x %llx", &guest_entry, &offset) == 2) {
        ++rows;
        if (sr_rt_guest_entry(guest_entry) != (void *)(base + offset)) ++mismatches;
    }
    fclose(file);
    printf("rows=%u mismatches=%u\n", rows, mismatches);
    return rows != 0 && mismatches == 0 ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "map") == 0) return map(argv[2]);
    if (argc == 3 && strcmp(argv[1], "run") == 0) return run(argv[2]);
    if (argc == 3 && strcmp(argv[1], "probe") == 0) return probe(argv[2]);
    return 64;
}
