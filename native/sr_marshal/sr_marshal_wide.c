#include "sr_marshal.h"

#include <errno.h>
#include <limits.h>
#include <string.h>

#define FIELD(so, to, sw, tw, kind) \
    {(so), (to), (sw), (tw), (kind), 0}

/* Field tables are verified against both Bionic ABIs by
 * tools/sr_bionic_abi_check.py (native/sr_hle/tests/bionic_abi_probe.c). */
static const struct sr_marshal_field activity_fields[] = {
    FIELD(0, 0, 4, 8, SR_FIELD_POINTER),    /* callbacks */
    FIELD(4, 8, 4, 8, SR_FIELD_HANDLE),     /* vm */
    FIELD(8, 16, 4, 8, SR_FIELD_HANDLE),    /* env */
    FIELD(12, 24, 4, 8, SR_FIELD_HANDLE),   /* clazz */
    FIELD(16, 32, 4, 8, SR_FIELD_POINTER),  /* internalDataPath */
    FIELD(20, 40, 4, 8, SR_FIELD_POINTER),  /* externalDataPath */
    FIELD(24, 48, 4, 4, SR_FIELD_SIGNED),   /* sdkVersion */
    FIELD(28, 56, 4, 8, SR_FIELD_POINTER),  /* instance */
    FIELD(32, 64, 4, 8, SR_FIELD_HANDLE),   /* assetManager */
    FIELD(36, 72, 4, 8, SR_FIELD_POINTER),  /* obbPath */
};

static const struct sr_marshal_field activity_callback_fields[] = {
    FIELD(0, 0, 4, 8, SR_FIELD_CALLBACK), FIELD(4, 8, 4, 8, SR_FIELD_CALLBACK),
    FIELD(8, 16, 4, 8, SR_FIELD_CALLBACK), FIELD(12, 24, 4, 8, SR_FIELD_CALLBACK),
    FIELD(16, 32, 4, 8, SR_FIELD_CALLBACK), FIELD(20, 40, 4, 8, SR_FIELD_CALLBACK),
    FIELD(24, 48, 4, 8, SR_FIELD_CALLBACK), FIELD(28, 56, 4, 8, SR_FIELD_CALLBACK),
    FIELD(32, 64, 4, 8, SR_FIELD_CALLBACK), FIELD(36, 72, 4, 8, SR_FIELD_CALLBACK),
    FIELD(40, 80, 4, 8, SR_FIELD_CALLBACK), FIELD(44, 88, 4, 8, SR_FIELD_CALLBACK),
    FIELD(48, 96, 4, 8, SR_FIELD_CALLBACK), FIELD(52, 104, 4, 8, SR_FIELD_CALLBACK),
    FIELD(56, 112, 4, 8, SR_FIELD_CALLBACK), FIELD(60, 120, 4, 8, SR_FIELD_CALLBACK),
};

static const struct sr_marshal_field addrinfo_fields[] = {
    FIELD(0, 0, 4, 4, SR_FIELD_SIGNED), FIELD(4, 4, 4, 4, SR_FIELD_SIGNED),
    FIELD(8, 8, 4, 4, SR_FIELD_SIGNED), FIELD(12, 12, 4, 4, SR_FIELD_SIGNED),
    FIELD(16, 16, 4, 4, SR_FIELD_UNSIGNED), FIELD(20, 24, 4, 8, SR_FIELD_POINTER),
    FIELD(24, 32, 4, 8, SR_FIELD_POINTER), FIELD(28, 40, 4, 8, SR_FIELD_POINTER),
};

static const struct sr_marshal_field hostent_fields[] = {
    FIELD(0, 0, 4, 8, SR_FIELD_POINTER), FIELD(4, 8, 4, 8, SR_FIELD_POINTER),
    FIELD(8, 16, 4, 4, SR_FIELD_SIGNED), FIELD(12, 20, 4, 4, SR_FIELD_SIGNED),
    FIELD(16, 24, 4, 8, SR_FIELD_POINTER),
};

static const struct sr_marshal_field iovec_fields[] = {
    FIELD(0, 0, 4, 8, SR_FIELD_POINTER), FIELD(4, 8, 4, 8, SR_FIELD_UNSIGNED),
};

static const struct sr_marshal_field msghdr_fields[] = {
    FIELD(0, 0, 4, 8, SR_FIELD_POINTER), FIELD(4, 8, 4, 4, SR_FIELD_UNSIGNED),
    FIELD(8, 16, 4, 8, SR_FIELD_POINTER), FIELD(12, 24, 4, 8, SR_FIELD_UNSIGNED),
    FIELD(16, 32, 4, 8, SR_FIELD_POINTER), FIELD(20, 40, 4, 8, SR_FIELD_UNSIGNED),
    FIELD(24, 48, 4, 4, SR_FIELD_SIGNED),
};

/* LP32 Bionic passwd has no pw_gecos; the LP64 one sits at 24. */
static const struct sr_marshal_field passwd_fields[] = {
    FIELD(0, 0, 4, 8, SR_FIELD_POINTER), FIELD(4, 8, 4, 8, SR_FIELD_POINTER),
    FIELD(8, 16, 4, 4, SR_FIELD_UNSIGNED), FIELD(12, 20, 4, 4, SR_FIELD_UNSIGNED),
    FIELD(16, 32, 4, 8, SR_FIELD_POINTER), FIELD(20, 40, 4, 8, SR_FIELD_POINTER),
};

/* Android armeabi-v7a stat (stat64 body) to AArch64 Bionic stat.  The adapter
 * copies named logical fields only; padding and reserved words are never
 * evidence. Both inode words map to the one 64-bit host st_ino; the legacy
 * word keeps its low 32 bits, as the kernel stat64 does. The 32-bit time
 * seconds keep their low bits too: the kernel's stat64 for ARM32 callers
 * truncates them, so a file dated before 1901 or after 2038 (archive and copy
 * tools write such dates) stats successfully instead of failing. */
static const struct sr_marshal_field stat_fields[] = {
    FIELD(0, 0, 8, 8, SR_FIELD_UNSIGNED),   /* st_dev */
    FIELD(12, 8, 4, 8, SR_FIELD_LOW_BITS),  /* legacy st_ino */
    FIELD(16, 16, 4, 4, SR_FIELD_UNSIGNED), FIELD(20, 20, 4, 4, SR_FIELD_UNSIGNED),
    FIELD(24, 24, 4, 4, SR_FIELD_UNSIGNED), FIELD(28, 28, 4, 4, SR_FIELD_UNSIGNED),
    FIELD(32, 32, 8, 8, SR_FIELD_UNSIGNED), /* st_rdev */
    FIELD(48, 48, 8, 8, SR_FIELD_SIGNED),   /* st_size */
    FIELD(56, 56, 4, 4, SR_FIELD_SIGNED),   /* st_blksize */
    FIELD(64, 64, 8, 8, SR_FIELD_SIGNED),   /* st_blocks */
    FIELD(72, 72, 4, 8, SR_FIELD_LOW_BITS), FIELD(76, 80, 4, 8, SR_FIELD_SIGNED),   /* st_atim */
    FIELD(80, 88, 4, 8, SR_FIELD_LOW_BITS), FIELD(84, 96, 4, 8, SR_FIELD_SIGNED),   /* st_mtim */
    FIELD(88, 104, 4, 8, SR_FIELD_LOW_BITS), FIELD(92, 112, 4, 8, SR_FIELD_SIGNED), /* st_ctim */
    FIELD(96, 8, 8, 8, SR_FIELD_UNSIGNED),  /* full st_ino */
};

static const struct sr_marshal_field time_pair_fields[] = {
    FIELD(0, 0, 4, 8, SR_FIELD_SIGNED), FIELD(4, 8, 4, 8, SR_FIELD_SIGNED),
};

static const struct sr_marshal_field tm_fields[] = {
    FIELD(0, 0, 4, 4, SR_FIELD_SIGNED), FIELD(4, 4, 4, 4, SR_FIELD_SIGNED),
    FIELD(8, 8, 4, 4, SR_FIELD_SIGNED), FIELD(12, 12, 4, 4, SR_FIELD_SIGNED),
    FIELD(16, 16, 4, 4, SR_FIELD_SIGNED), FIELD(20, 20, 4, 4, SR_FIELD_SIGNED),
    FIELD(24, 24, 4, 4, SR_FIELD_SIGNED), FIELD(28, 28, 4, 4, SR_FIELD_SIGNED),
    FIELD(32, 32, 4, 4, SR_FIELD_SIGNED), FIELD(36, 40, 4, 8, SR_FIELD_SIGNED),
    FIELD(40, 48, 4, 8, SR_FIELD_POINTER),
};

static const struct sr_marshal_field scalar_key_field[] = {
    FIELD(0, 0, 4, 8, SR_FIELD_UNSIGNED),
};

static const struct sr_marshal_field scalar_same_field[] = {
    FIELD(0, 0, 4, 4, SR_FIELD_UNSIGNED),
};

static const struct sr_marshal_family families[] = {
    {"ANativeActivity32", 40, 80, 10, 0, activity_fields},
    {"ANativeActivityCallbacks32", 64, 128, 16, 0, activity_callback_fields},
    {"addrinfo32", 32, 48, 8, 0, addrinfo_fields},
    {"fd_set32", 128, 128, 0, SR_FAMILY_OPAQUE_COPY, NULL},
    {"hostent32", 20, 32, 5, 0, hostent_fields},
    {"iovec32", 8, 16, 2, 0, iovec_fields},
    {"mbstate32", 4, 8, 1, 0, scalar_same_field},
    {"msghdr32", 28, 56, 7, 0, msghdr_fields},
    {"passwd32", 24, 48, 6, 0, passwd_fields},
    {"pollfd32", 8, 8, 0, SR_FAMILY_OPAQUE_COPY, NULL},
    {"pthread32", 4, 8, 1, 0, scalar_key_field},
    {"sem32", 4, 8, 1, 0, scalar_key_field},
    {"sockaddr32", 1, 1, 0, SR_FAMILY_BOUNDED_COPY, NULL},
    {"stat32", 104, 128, 17, 0, stat_fields},
    {"timespec32", 8, 16, 2, 0, time_pair_fields},
    {"timeval32", 8, 16, 2, 0, time_pair_fields},
    {"timezone32", 8, 8, 0, SR_FAMILY_OPAQUE_COPY, NULL},
    {"tm32", 44, 56, 11, 0, tm_fields},
    {"utimbuf32", 8, 16, 2, 0, time_pair_fields},
};

static uint64_t read_unsigned(const uint8_t *bytes, unsigned width) {
    uint64_t value = 0;
    for (unsigned index = 0; index < width; ++index)
        value |= (uint64_t)bytes[index] << (8U * index);
    return value;
}

static int64_t read_signed(const uint8_t *bytes, unsigned width) {
    uint64_t value = read_unsigned(bytes, width);
    if (width < 8 && (value & (UINT64_C(1) << (width * 8U - 1U))))
        value |= UINT64_MAX << (width * 8U);
    return (int64_t)value;
}

static void write_unsigned(uint8_t *bytes, unsigned width, uint64_t value) {
    for (unsigned index = 0; index < width; ++index)
        bytes[index] = (uint8_t)(value >> (8U * index));
}

static int fits_unsigned(uint64_t value, unsigned width) {
    return width == 8 || value < (UINT64_C(1) << (width * 8U));
}

static int fits_signed(int64_t value, unsigned width) {
    if (width == 8) return 1;
    int64_t minimum = -(INT64_C(1) << (width * 8U - 1U));
    int64_t maximum = (INT64_C(1) << (width * 8U - 1U)) - 1;
    return value >= minimum && value <= maximum;
}

const struct sr_marshal_family *sr_marshal_family_find(const char *name) {
    if (name == NULL) return NULL;
    for (size_t index = 0; index < sizeof(families) / sizeof(families[0]); ++index)
        if (strcmp(families[index].name, name) == 0) return &families[index];
    return NULL;
}

size_t sr_marshal_family_count(void) {
    return sizeof(families) / sizeof(families[0]);
}

static int checked_sizes(const struct sr_marshal_family *family,
                         size_t source, size_t target) {
    if (family == NULL) return EINVAL;
    if (family->flags & SR_FAMILY_BOUNDED_COPY)
        return source != 0 && source == target ? 0 : EINVAL;
    return source >= family->source_size && target >= family->target_size ? 0 : EINVAL;
}

int sr_marshal_wide_to_host(const struct sr_marshal_family *family,
                            const void *guest, size_t guest_size,
                            void *host, size_t host_size,
                            const struct sr_marshal_pointer_ops *pointers) {
    if (guest == NULL || host == NULL || checked_sizes(family, guest_size, host_size) != 0)
        return EINVAL;
    if (family->flags & SR_FAMILY_BOUNDED_COPY) {
        memcpy(host, guest, guest_size); return 0;
    }
    memset(host, 0, family->target_size);
    if (family->flags & SR_FAMILY_OPAQUE_COPY) {
        memcpy(host, guest, family->source_size); return 0;
    }
    const uint8_t *source = guest;
    uint8_t *target = host;
    for (unsigned index = 0; index < family->field_count; ++index) {
        const struct sr_marshal_field *field = &family->fields[index];
        uint64_t value;
        if (field->role == SR_FIELD_SIGNED) {
            value = (uint64_t)read_signed(source + field->source_offset, field->source_width);
        } else if (field->role == SR_FIELD_UNSIGNED || field->role == SR_FIELD_LOW_BITS) {
            value = read_unsigned(source + field->source_offset, field->source_width);
        } else {
            uint32_t guest_value = (uint32_t)read_unsigned(
                source + field->source_offset, field->source_width);
            if (guest_value == 0) value = 0;
            else if (pointers == NULL || pointers->to_host == NULL ||
                     pointers->to_host(pointers->opaque, guest_value, field->role, &value) != 0)
                return EFAULT;
        }
        write_unsigned(target + field->target_offset, field->target_width, value);
    }
    return 0;
}

int sr_marshal_wide_to_guest(const struct sr_marshal_family *family,
                             const void *host, size_t host_size,
                             void *guest, size_t guest_size,
                             const struct sr_marshal_pointer_ops *pointers) {
    if (guest == NULL || host == NULL || checked_sizes(family, guest_size, host_size) != 0)
        return EINVAL;
    if (family->flags & SR_FAMILY_BOUNDED_COPY) {
        memcpy(guest, host, guest_size); return 0;
    }
    memset(guest, 0, family->source_size);
    if (family->flags & SR_FAMILY_OPAQUE_COPY) {
        memcpy(guest, host, family->source_size); return 0;
    }
    const uint8_t *source = host;
    uint8_t *target = guest;
    for (unsigned index = 0; index < family->field_count; ++index) {
        const struct sr_marshal_field *field = &family->fields[index];
        uint64_t value = read_unsigned(source + field->target_offset, field->target_width);
        uint64_t narrowed;
        if (field->role == SR_FIELD_SIGNED) {
            int64_t signed_value = read_signed(source + field->target_offset, field->target_width);
            if (!fits_signed(signed_value, field->source_width)) return EOVERFLOW;
            narrowed = (uint64_t)signed_value;
        } else if (field->role == SR_FIELD_UNSIGNED) {
            if (!fits_unsigned(value, field->source_width)) return EOVERFLOW;
            narrowed = value;
        } else if (field->role == SR_FIELD_LOW_BITS) {
            narrowed = value;
        } else if (value == 0) {
            narrowed = 0;
        } else {
            uint32_t guest_value;
            if (pointers == NULL || pointers->to_guest == NULL ||
                pointers->to_guest(pointers->opaque, value, field->role, &guest_value) != 0)
                return EFAULT;
            narrowed = guest_value;
        }
        write_unsigned(target + field->source_offset, field->source_width, narrowed);
    }
    return 0;
}

int sr_marshal_logical_snapshot(const struct sr_marshal_family *family,
                                int target_side, const void *bytes, size_t size,
                                const struct sr_marshal_pointer_ops *pointers,
                                struct sr_marshal_logical_snapshot *snapshot) {
    if (family == NULL || bytes == NULL || snapshot == NULL || family->field_count > 24 ||
        size < (target_side ? family->target_size : family->source_size)) return EINVAL;
    memset(snapshot, 0, sizeof(*snapshot));
    snapshot->family = family->name;
    if (family->flags & (SR_FAMILY_OPAQUE_COPY | SR_FAMILY_BOUNDED_COPY)) {
        size_t logical_size = family->flags & SR_FAMILY_BOUNDED_COPY ? size :
            (target_side ? family->target_size : family->source_size);
        size_t fields = (logical_size + 7U) / 8U;
        if (fields > 24) return EOVERFLOW;
        snapshot->field_count = (uint16_t)fields;
        const uint8_t *source = bytes;
        for (size_t index = 0; index < fields; ++index) {
            size_t remaining = logical_size - index * 8U;
            unsigned width = remaining < 8U ? (unsigned)remaining : 8U;
            snapshot->fields[index] = (struct sr_marshal_logical_field){
                .source_offset = (uint16_t)(index * 8U), .role = SR_FIELD_UNSIGNED,
                .value = read_unsigned(source + index * 8U, width),
            };
        }
        return 0;
    }
    snapshot->field_count = family->field_count;
    const uint8_t *source = bytes;
    for (unsigned index = 0; index < family->field_count; ++index) {
        const struct sr_marshal_field *field = &family->fields[index];
        unsigned offset = target_side ? field->target_offset : field->source_offset;
        unsigned width = target_side ? field->target_width : field->source_width;
        uint64_t value = field->role == SR_FIELD_SIGNED ?
            (uint64_t)read_signed(source + offset, width) : read_unsigned(source + offset, width);
        if (target_side && field->role == SR_FIELD_LOW_BITS && width > field->source_width)
            value &= (UINT64_C(1) << (8U * field->source_width)) - 1U;
        if (target_side && field->role >= SR_FIELD_POINTER && field->role <= SR_FIELD_CALLBACK &&
            value != 0) {
            uint32_t logical;
            if (pointers == NULL || pointers->to_guest == NULL ||
                pointers->to_guest(pointers->opaque, value, field->role, &logical) != 0)
                return EFAULT;
            value = logical;
        }
        snapshot->fields[index] = (struct sr_marshal_logical_field){
            .source_offset = field->source_offset, .role = field->role, .value = value,
        };
    }
    return 0;
}
