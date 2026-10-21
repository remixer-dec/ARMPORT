#ifndef ARMPORT_SR_PC_MAP_H
#define ARMPORT_SR_PC_MAP_H

/* Immutable, little-endian reverse index. Callers own their decoded entry:
 * no TLS/global scratch is shared with a nested signal or another thread. */
#include "sr_runtime.h"
#include <stdbool.h>
#include <string.h>
#include <limits.h>

#define SR_HOST_MAP_COMPACT 1U
#define SR_PC_MAP_BLOCK_SIZE 32U

struct sr_pc_map_header {
    uint32_t magic, version, count, blocks, bytes, block_size, reserved[2];
};
struct sr_pc_map_block {
    int32_t low, high;
    uint32_t guest, offset, bytes;
    uint16_t count;
    uint8_t isa, reserved;
};
struct sr_pc_map_reader {
    const uint8_t *cursor, *end;
    int64_t host;
    uint32_t guest;
    uint8_t isa;
};
_Static_assert(sizeof(struct sr_pc_map_header)==32, "PC map header ABI");
_Static_assert(sizeof(struct sr_pc_map_block)==24, "PC map checkpoint ABI");

static inline bool sr_pc_map_header(const void *data, uint32_t count,
                                     struct sr_pc_map_header *h) {
    memcpy(h, data, sizeof(*h));
    return h->magic==UINT32_C(0x4d485253) && h->version==1U && h->count==count &&
        count!=0 && h->block_size==SR_PC_MAP_BLOCK_SIZE && h->blocks!=0 &&
        h->blocks<=count && h->reserved[0]==0 && h->reserved[1]==0 &&
        (uint64_t)sizeof(*h)+(uint64_t)h->blocks*24U < h->bytes &&
        h->bytes <= (uint64_t)count*40U+32U;
}

static inline bool sr_pc_map_block(const void *data, const struct sr_pc_map_header *h,
        uint32_t index, struct sr_pc_map_block *b, struct sr_pc_map_reader *r) {
    if (index>=h->blocks) return false;
    memcpy(b, (const uint8_t *)data+32U+(size_t)index*24U, sizeof(*b));
    if (b->low>=b->high || b->low%4 || b->high%4 || !b->count ||
        b->count>SR_PC_MAP_BLOCK_SIZE || b->isa<1 || b->isa>3 || b->reserved ||
        b->offset < (uint64_t)32U+(uint64_t)h->blocks*24U ||
        !b->bytes || (uint64_t)b->offset+b->bytes>h->bytes) return false;
    r->cursor=(const uint8_t *)data+b->offset;
    r->end=r->cursor+b->bytes;
    r->host=b->low; r->guest=b->guest; r->isa=b->isa;
    return true;
}

static inline bool sr_pc_map_uint(struct sr_pc_map_reader *r, uint32_t *out) {
    uint32_t value=0;
    for (unsigned shift=0; shift<35U; shift+=7U) {
        if (r->cursor==r->end) return false;
        const uint8_t byte=*r->cursor++;
        if (shift==28U && byte>15U) return false;
        value|=(uint32_t)(byte&127U)<<shift;
        if (!(byte&128U)) {
            if (shift && byte==0) return false;
            *out=value; return true;
        }
    }
    return false;
}

static inline bool sr_pc_map_next(struct sr_pc_map_reader *r,
                                   struct sr_host_map_entry *entry) {
    uint32_t token, value;
    if (!sr_pc_map_uint(r,&token) || token<2U || (token>>1U)>UINT32_MAX/4U)
        return false;
    if (token&1U) {
        if (r->cursor==r->end) return false;
        const uint8_t flags=*r->cursor++;
        if ((flags&~15U) || (flags&3U)==0) return false;
        r->isa=flags&3U;
        if (flags&4U) {
            if (!sr_pc_map_uint(r,&value)) return false;
            /* Unsigned arithmetic intentionally implements 32-bit guest wrap. */
            const uint32_t delta=(value>>1U) ^ (0U-(value&1U));
            r->guest+=delta;
        }
        if (flags&8U) {
            if (!sr_pc_map_uint(r,&value) || !value) return false;
            r->host+=(int64_t)value*4;
        }
    }
    const uint32_t size=(token>>1U)*4U;
    if (r->host<INT32_MIN || r->host+size>INT32_MAX || !r->guest ||
        r->guest%(r->isa==1U?4U:2U)) return false;
    *entry=(struct sr_host_map_entry){(int32_t)r->host,size,r->guest,r->isa,
                                    r->isa==2U?2U:4U,0};
    r->host+=size; r->guest+=entry->guest_size;
    return true;
}

typedef bool (*sr_pc_map_check)(const struct sr_host_map_entry *, void *);
static inline bool sr_pc_map_validate(const void *data, uint32_t count,
                                       sr_pc_map_check check, void *opaque) {
    struct sr_pc_map_header h;
    if (!sr_pc_map_header(data,count,&h)) return false;
    int64_t previous_end=INT64_MIN;
    uint64_t total=0, offset=32U+(uint64_t)h.blocks*24U;
    for (uint32_t i=0;i<h.blocks;++i) {
        struct sr_pc_map_block b; struct sr_pc_map_reader r;
        if (!sr_pc_map_block(data,&h,i,&b,&r) || b.low<previous_end || b.offset!=offset)
            return false;
        for (uint32_t j=0;j<b.count;++j) {
            struct sr_host_map_entry entry;
            if (!sr_pc_map_next(&r,&entry) || (j==0 && (entry.host_offset!=b.low ||
                entry.guest_pc!=b.guest || entry.isa!=b.isa)) ||
                (check && !check(&entry,opaque))) return false;
        }
        if (r.cursor!=r.end || r.host!=b.high) return false;
        total+=b.count; previous_end=b.high; offset+=b.bytes;
    }
    return total==count && offset==h.bytes;
}

static inline bool sr_pc_map_lookup(const void *data, uint32_t count, int64_t delta,
                                     struct sr_host_map_entry *out) {
    struct sr_pc_map_header h;
    if (!sr_pc_map_header(data,count,&h)) return false;
    uint32_t low=0, high=h.blocks;
    while (low<high) {
        const uint32_t mid=low+(high-low)/2;
        int32_t start;
        memcpy(&start,(const uint8_t *)data+32U+(size_t)mid*24U,sizeof(start));
        if (start<=delta) low=mid+1; else high=mid;
    }
    if (!low) return false;
    struct sr_pc_map_block b; struct sr_pc_map_reader r;
    if (!sr_pc_map_block(data,&h,low-1U,&b,&r) || delta>=b.high) return false;
    for (uint32_t i=0;i<b.count;++i) {
        struct sr_host_map_entry entry;
        if (!sr_pc_map_next(&r,&entry) || delta<entry.host_offset) return false;
        if (delta<(int64_t)entry.host_offset+entry.host_size) { *out=entry; return true; }
    }
    return false;
}
#endif
