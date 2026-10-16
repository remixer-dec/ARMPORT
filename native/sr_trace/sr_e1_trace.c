#define _GNU_SOURCE 1

#include "sr_e1_trace_internal.h"
#include "sr_e1_extent.h"
#include "sr_e1_observe.h"
#include "sr_e1_variadic.h"
#include "sr_trace_digest.h"
#include "sr_e2_payload_capture.h"
#include "sr_e1_gl_diagnostic.h"

#include <android/native_activity.h>
#include <android/log.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define SR_E1_HEADER_MAGIC "SRE1TRC"
#define SR_E1_RECORD_MAGIC UINT32_C(0x31524553)
#define SR_E1_RECORD_END UINT32_C(0x444e4531)
#define SR_E1_EVENT_ENTER UINT32_C(0xffffffff)
#define SR_E1_EVENT_EXIT UINT32_C(0xfffffffe)
#define SR_E1_EVENT_ERROR UINT32_C(0xfffffffd)
#define SR_E1_EVENT_MARK UINT32_C(0xfffffffc)
#define SR_E1_TRACE_LIMIT_CODE UINT32_C(0x54524345)
#define SR_E1_CONTROL_PORT 49322
#define SR_E1_CONTROL_MAX_READ (256u * 1024u)
#define SR_E1_CONTROL_START_SECONDS 3
#define SR_E1_IMAGE_MB 1u
#define SR_E1_IMAGE_FMOD 2u

struct __attribute__((packed)) sr_e1_header {
    uint8_t magic[8];
    uint16_t version;
    uint16_t header_size;
    uint32_t flags;
    uint8_t ledger_id[32];
    uint64_t start_ns;
    uint32_t meta_count;
    uint32_t reserved;
};

struct __attribute__((packed)) sr_e1_record {
    uint32_t magic;
    uint16_t size;
    uint8_t kind;
    uint8_t flags;
    uint32_t thread;
    uint64_t sequence;
    uint32_t import_index;
    uint8_t word_count;
    uint8_t buffer_count;
    uint16_t reserved;
    uint32_t result_lo;
    uint32_t result_hi;
    int32_t error_number;
    uint64_t timestamp_ns;
};

struct __attribute__((packed)) sr_e1_buffer_record {
    uint8_t argument;
    uint8_t phase;
    uint16_t flags;
    uint32_t length;
    uint8_t sha256[32];
};


struct sr_e1_pending {
    uint32_t index;
    uint32_t word_count;
    uint32_t words[32];
    uint32_t thread;
    uint64_t sequence;
    uintptr_t return_lr;
    uint8_t traced;
    uint8_t gl_symbol;
    uint64_t gl_sequence;
    uint8_t flags;
    uint8_t pre_count;
    struct sr_e1_buffer_record pre[SR_E1_MAX_BUFFERS];
    uint8_t *pre_snapshots[SR_E1_MAX_BUFFERS];
    struct sr_e1_variadic_layout variadic;
};

struct sr_e1_tls {
    uint32_t thread;
    uint64_t sequence;
    uint32_t depth;
    uint32_t in_logger;
    uint64_t gl_sequence;
    struct sr_e1_pending pending[SR_E1_MAX_DEPTH];
};

struct sr_e1_image {
    const char *name;
    uintptr_t base;
    const Elf32_Phdr *phdr;
    Elf32_Half phnum;
    uint8_t bit;
};

static void *sr_e1_targets_storage[1024];
static uint8_t sr_e1_memberships[1024];
static _Atomic uint32_t sr_e1_next_thread = 1;
static _Atomic uint32_t sr_e1_capture_errors = 0;
static _Atomic uint32_t sr_e1_sample_counts[1024];
static uint32_t sr_e1_patched_relocations;
static uint32_t sr_e1_gl_patched_relocations;
extern const uint32_t sr_e1_gl_enabled __attribute__((weak, visibility("hidden")));
extern const uint32_t sr_e1_gl_expected_relocations __attribute__((weak, visibility("hidden")));
static struct sr_e1_gl_capture sr_e1_gl = {.fd=-1};
static uint32_t sr_e1_gl_phase;
/* Build support alone never opts a long E1/E2 session into bounded GL capture.
   This launch policy is fixed before imports are patched or the game starts. */
static bool sr_e1_gl_requested;
static bool sr_e1_gl_active(void) { return sr_e1_gl_requested && &sr_e1_gl_enabled && sr_e1_gl_enabled==1u; }
static uint32_t sr_e1_observed_relocations;
static __thread struct sr_e1_tls sr_e1_tls;
static pthread_mutex_t sr_e1_write_lock = PTHREAD_MUTEX_INITIALIZER;
static int sr_e1_trace_fd = -1;
extern const uint32_t sr_e1_payload_capture __attribute__((weak, visibility("hidden")));
extern const uint32_t sr_e1_format_payload_capture __attribute__((weak, visibility("hidden")));
extern const uint32_t sr_e1_entry_errno_seed_enabled __attribute__((weak, visibility("hidden")));
extern const int32_t sr_e1_entry_errno_seed __attribute__((weak, visibility("hidden")));
extern const uint8_t sr_e1_result_types[] __attribute__((weak, visibility("hidden")));
static struct sr_e2_payload_capture sr_e1_payloads = {.fd = -1};
static bool sr_e1_capture_payloads;
static uint64_t sr_e1_start_ns;
static uint64_t sr_e1_trace_bytes;
static _Atomic bool sr_e1_trace_full;
static _Atomic bool sr_e1_trace_paused;
static _Atomic bool sr_e1_control_started;
static pthread_mutex_t sr_e1_control_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t sr_e1_control_condition = PTHREAD_COND_INITIALIZER;
static char sr_e1_control_token[65];
static bool sr_e1_control_token_ready;
static bool sr_e1_control_server_ready;
static bool sr_e1_control_capture_window = true;
static JavaVM *sr_e1_activity_vm;
static jobject sr_e1_activity_object;

static void sr_e1_emit_event(uint32_t event, uint32_t value);
static void sr_e1_emit_event_locked(uint32_t event, uint32_t value);
static void sr_e1_mark_trace_full_locked(void);
static bool sr_e1_start_control_server(ANativeActivity *activity);

__attribute__((noreturn)) static void sr_e1_fail(uint32_t code) {
    __android_log_print(ANDROID_LOG_ERROR, "armport-sr-e1", "SR_E1_INIT_%u", code);
    if (sr_e1_trace_fd >= 0) {
        sr_e1_emit_event(SR_E1_EVENT_ERROR, code);
        (void)fsync(sr_e1_trace_fd);
    }
    abort();
}


static uint64_t sr_e1_now(void) {
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) return 0;
    return (uint64_t)value.tv_sec * UINT64_C(1000000000) + (uint64_t)value.tv_nsec;
}

static bool sr_e1_write_all(const void *data_value, size_t size) {
    const uint8_t *data = (const uint8_t *)data_value;
    while (size) {
        ssize_t count = write(sr_e1_trace_fd, data, size);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        data += (size_t)count; size -= (size_t)count;
    }
    return true;
}

static bool sr_e1_write_record_locked(const void *data_value, size_t size) {
    if (size > SR_E1_MAX_TRACE_BYTES - sr_e1_trace_bytes) return false;
    if (!sr_e1_write_all(data_value, size)) return false;
    sr_e1_trace_bytes += size;
    return true;
}

static bool sr_e1_should_trace(uint32_t index) {
    const struct sr_e1_meta *meta = &sr_e1_metas[index];
    if (meta->trace_policy == SR_E1_TRACE_ALWAYS) return true;
    if (meta->trace_policy != SR_E1_TRACE_SAMPLE || !meta->sample_limit) return false;
    uint32_t count = atomic_fetch_add(&sr_e1_sample_counts[index], 1);
    return count < meta->sample_limit;
}

static bool sr_e1_should_monitor(const char *symbol) {
    return !strcmp(symbol,"malloc")||!strcmp(symbol,"calloc")||!strcmp(symbol,"realloc")||
        !strcmp(symbol,"open")||!strcmp(symbol,"fopen");
}

static void sr_e1_anomaly(const struct sr_e1_pending *pending, uint64_t result, int saved_errno) {
    const char *symbol=sr_e1_metas[pending->index].symbol;uint64_t size=0;const char *path=NULL;bool failed=false;
    if(!strcmp(symbol,"malloc")){size=pending->words[0];failed=(uint32_t)result==0;}
    else if(!strcmp(symbol,"calloc")){size=(uint64_t)pending->words[0]*pending->words[1];failed=(uint32_t)result==0;}
    else if(!strcmp(symbol,"realloc")){size=pending->words[1];failed=(uint32_t)result==0&&size!=0;}
    else if(!strcmp(symbol,"open")){path=(const char *)(uintptr_t)pending->words[0];failed=(int32_t)result<0;}
    else if(!strcmp(symbol,"fopen")){path=(const char *)(uintptr_t)pending->words[0];failed=(uint32_t)result==0;}
    if(!failed)return;
    if(path)__android_log_print(ANDROID_LOG_ERROR,"armport-sr-e1","SR_E1_ANOMALY symbol=%s errno=%d path=%.192s",symbol,saved_errno,path);
    else __android_log_print(ANDROID_LOG_ERROR,"armport-sr-e1","SR_E1_ANOMALY symbol=%s errno=%d size=%llu",symbol,saved_errno,(unsigned long long)size);
}

static void sr_e1_reset_sample_windows(void) {
    for(uint32_t index=0;index<sr_e1_meta_count&&index<1024u;++index)atomic_store(&sr_e1_sample_counts[index],0);
}

static uint32_t sr_e1_thread(void) {
    if (!sr_e1_tls.thread) sr_e1_tls.thread = atomic_fetch_add(&sr_e1_next_thread, 1);
    return sr_e1_tls.thread;
}

static uint32_t sr_e1_arg_word(const struct sr_e1_pending *pending, uint32_t argument) {
    if (argument >= sr_e1_metas[pending->index].argument_count) return 0;
    uint32_t word = sr_e1_metas[pending->index].argument_word[argument];
    return word < pending->word_count ? pending->words[word] : 0;
}

static bool sr_e1_length(const struct sr_e1_pending *pending, const struct sr_e1_buffer_rule *rule,
                         uint64_t result, uint32_t *length, const void *pointer) {
    switch (rule->length_kind) {
        case SR_E1_LEN_CSTRING:
            return sr_e1_observe_string(pointer, 1, SR_E1_MAX_BUFFER_BYTES, true, length);
        case SR_E1_LEN_WSTRING:
            return sr_e1_observe_string(pointer, 4, SR_E1_MAX_BUFFER_BYTES, true, length);
        case SR_E1_LEN_CSTRING_ARG:
            return sr_e1_observe_string(pointer, 1, sr_e1_arg_word(pending, rule->a), false, length);
        case SR_E1_LEN_I32_PAIRS:
            return rule->unit == 4 && sr_e1_observe_i32_pairs(pointer,
                (uint32_t)rule->a | (uint32_t)rule->b << 8, SR_E1_MAX_BUFFER_BYTES, length);
        case SR_E1_LEN_FIXED:
            return sr_e1_numeric_extent(rule->length_kind, rule->a, 0, rule->unit, 0, 0, 0, length);
        case SR_E1_LEN_ARG:
        case SR_E1_LEN_ARG_MUL_ARG:
        case SR_E1_LEN_RESULT_MIN_ARG:
        case SR_E1_LEN_RESULT_MUL_ARG:
        case SR_E1_LEN_RESULT_NUL:
        case SR_E1_LEN_RESULT_NUL_MIN_ARG: {
            const struct sr_e1_meta *meta = &sr_e1_metas[pending->index];
            return sr_e1_numeric_extent(rule->length_kind, sr_e1_arg_word(pending, rule->a),
                                       sr_e1_arg_word(pending, rule->b), rule->unit, result,
                                       meta->result_words,
                                       sr_e1_result_types ? sr_e1_result_types[pending->index] : SR_E1_RESULT_UNKNOWN,
                                       length);
        }
        default: return false;
    }
}

static bool sr_e1_capture_span(const struct sr_e1_pending *pending, unsigned argument, unsigned phase,
                              uint32_t length, struct sr_e1_buffer_record *out, uint8_t **snapshot) {
    const void *pointer = (const void *)(uintptr_t)sr_e1_arg_word(pending, argument);
    memset(out, 0, sizeof(*out)); out->argument=argument; out->phase=phase; out->length=length;
    struct sr_e1_sha256 hash; sr_e1_sha_init(&hash);
    if (length && pointer) {
        if (snapshot) {
            if (length > 32u * 1024u * 1024u) return false;
            *snapshot = malloc(length);
            if (!*snapshot) return false;
            if (!sr_e1_observe_copy(*snapshot, pointer, length)) return false;
            sr_e1_sha_update(&hash, *snapshot, length);
        } else {
            uint8_t bytes[4096];
            uint32_t offset = 0;
            while (offset < length) {
                uint32_t amount = length - offset;
                if (amount > sizeof(bytes)) amount = sizeof(bytes);
                if ((uintptr_t)pointer > UINTPTR_MAX - offset ||
                    !sr_e1_observe_copy(bytes, (const void *)((uintptr_t)pointer + offset), amount)) return false;
                sr_e1_sha_update(&hash, bytes, amount);
                offset += amount;
            }
        }
    }
    else if (length && !pointer) return false;
    sr_e1_sha_final(&hash, out->sha256); return true;
}
static bool sr_e1_capture_buffer(const struct sr_e1_pending *pending, const struct sr_e1_buffer_rule *rule,
                                 uint64_t result, struct sr_e1_buffer_record *out, uint8_t **snapshot) {
    const void *pointer = (const void *)(uintptr_t)sr_e1_arg_word(pending, rule->argument);
    uint32_t length;
    return sr_e1_length(pending, rule, result, &length, pointer) &&
        sr_e1_capture_span(pending, rule->argument, rule->phase, length, out, snapshot);
}
static bool sr_e1_capture_variadic(const struct sr_e1_pending *pending,
    const struct sr_e1_variadic_buffer *buffer, int32_t result,
    struct sr_e1_buffer_record *out, uint8_t **snapshot) {
    unsigned argument; uint32_t length;
    const void *pointer = (const void *)(uintptr_t)pending->words[buffer->word];
    return sr_e1_variadic_argument(&sr_e1_metas[pending->index], buffer->word, &argument) &&
        sr_e1_variadic_extent(buffer, pointer, result, &length) &&
        sr_e1_capture_span(pending, argument, buffer->phase, length, out, snapshot);
}

static void sr_e1_emit(const struct sr_e1_pending *pending, uint64_t result, int saved_errno,
                       const struct sr_e1_buffer_record *post, uint8_t *const *snapshots,
                       uint32_t post_count, uint64_t timestamp) {
    uint8_t bytes[1024];
    struct sr_e1_record record;
    uint32_t buffer_count = pending->pre_count + post_count;
    uint32_t size = sizeof(record) + pending->word_count * 4u + buffer_count * sizeof(struct sr_e1_buffer_record) + 4u;
    if (size > sizeof(bytes)) { atomic_fetch_add(&sr_e1_capture_errors, 1); return; }
    memset(&record,0,sizeof(record)); record.magic=SR_E1_RECORD_MAGIC; record.size=(uint16_t)size;
    record.thread=pending->thread; record.sequence=pending->sequence; record.import_index=pending->index;
    record.flags=pending->flags;
    record.word_count=(uint8_t)pending->word_count; record.buffer_count=(uint8_t)buffer_count;
    record.result_lo=(uint32_t)result; record.result_hi=(uint32_t)(result>>32); record.error_number=saved_errno; record.timestamp_ns=timestamp;
    uint8_t *cursor=bytes; memcpy(cursor,&record,sizeof(record)); cursor+=sizeof(record);
    memcpy(cursor,pending->words,pending->word_count*4u); cursor+=pending->word_count*4u;
    memcpy(cursor,pending->pre,pending->pre_count*sizeof(*pending->pre)); cursor+=pending->pre_count*sizeof(*pending->pre);
    memcpy(cursor,post,post_count*sizeof(*post)); cursor+=post_count*sizeof(*post);
    uint32_t end=SR_E1_RECORD_END; memcpy(cursor,&end,sizeof(end));
    pthread_mutex_lock(&sr_e1_write_lock);
    uint64_t remaining = SR_E1_MAX_TRACE_BYTES - sr_e1_trace_bytes;
    uint64_t error_record_size = sizeof(struct sr_e1_record) + 4u;
    if (atomic_load(&sr_e1_trace_paused)) {
        pthread_mutex_unlock(&sr_e1_write_lock);
        return;
    }
    bool ok = !atomic_load(&sr_e1_trace_full) && remaining >= size && remaining - size >= error_record_size &&
              sr_e1_write_record_locked(bytes, size);
    if (ok && sr_e1_capture_payloads) {
        for (uint32_t i = 0; i < pending->pre_count; ++i) {
            const struct sr_e1_meta *meta = &sr_e1_metas[pending->index];
            if (!(&sr_e1_format_payload_capture && sr_e1_format_payload_capture == 1u &&
                    meta->variadic_mode && pending->pre[i].argument == meta->format_argument)) continue;
            if (pending->pre[i].flags || !sr_e2_payload_append_phase(&sr_e1_payloads, pending->thread,
                    pending->sequence, pending->pre[i].argument, 1, pending->pre_snapshots[i], pending->pre[i].length)) {
                atomic_fetch_add(&sr_e1_capture_errors, 1);
                sr_e1_emit_event_locked(SR_E1_EVENT_ERROR, UINT32_C(0x5041594c));
                ok = false; break;
            }
        }
        for (uint32_t i = 0; i < post_count; ++i) {
            if (!ok) break;
            if (post[i].flags || !sr_e2_payload_append(&sr_e1_payloads, pending->thread, pending->sequence,
                                                      post[i].argument, snapshots[i], post[i].length)) {
                atomic_fetch_add(&sr_e1_capture_errors, 1);
                sr_e1_emit_event_locked(SR_E1_EVENT_ERROR, UINT32_C(0x5041594c));
                ok = false; break;
            }
        }
    }
    if (!ok && !atomic_load(&sr_e1_trace_full)) sr_e1_mark_trace_full_locked();
    pthread_mutex_unlock(&sr_e1_write_lock);
}

static void sr_e1_emit_event_locked(uint32_t event, uint32_t value) {
    if (sr_e1_trace_fd < 0) return;
    struct sr_e1_pending pending; memset(&pending,0,sizeof(pending)); pending.index=event;
    pending.thread=sr_e1_thread(); pending.sequence=sr_e1_tls.sequence++;
    uint8_t bytes[sizeof(struct sr_e1_record)+4]; struct sr_e1_record record; memset(&record,0,sizeof(record));
    record.magic=SR_E1_RECORD_MAGIC; record.size=sizeof(bytes); record.kind=1; record.thread=pending.thread;
    record.sequence=pending.sequence; record.import_index=event; record.result_lo=value; record.timestamp_ns=sr_e1_now();
    memcpy(bytes,&record,sizeof(record)); uint32_t end=SR_E1_RECORD_END; memcpy(bytes+sizeof(record),&end,4);
    (void)sr_e1_write_record_locked(bytes,sizeof(bytes));
}

static void sr_e1_mark_trace_full_locked(void) {
    if (atomic_exchange(&sr_e1_trace_full, true)) return;
    atomic_fetch_add(&sr_e1_capture_errors, 1);
    sr_e1_emit_event_locked(SR_E1_EVENT_ERROR, SR_E1_TRACE_LIMIT_CODE);
}

static void sr_e1_emit_event(uint32_t event, uint32_t value) {
    int saved = errno;
    pthread_mutex_lock(&sr_e1_write_lock);
    if (!atomic_load(&sr_e1_trace_full) || event == SR_E1_EVENT_ERROR) sr_e1_emit_event_locked(event, value);
    pthread_mutex_unlock(&sr_e1_write_lock);
    errno = saved;
}

void *sr_e1_before(uint32_t index, const uint32_t *saved, const uint32_t *incoming_sp) {
    int entry_errno=errno;
    if (index >= sr_e1_meta_count || !sr_e1_targets_storage[index]) sr_e1_fail(20);
    if (sr_e1_tls.depth >= SR_E1_MAX_DEPTH) sr_e1_fail(23);
    /* Every wrapper entry occupies one LIFO frame. Keeping skipped calls in a
       separate stack corrupts returns when a skipped outer call contains a
       traced inner call. */
    struct sr_e1_pending *pending=&sr_e1_tls.pending[sr_e1_tls.depth++];memset(pending,0,sizeof(*pending));
    pending->index=index;pending->return_lr=saved[5];
    if (atomic_load(&sr_e1_trace_full) || atomic_load(&sr_e1_trace_paused) || sr_e1_tls.in_logger) {
        errno=entry_errno; return sr_e1_targets_storage[index];
    }
    const struct sr_e1_meta *meta=&sr_e1_metas[index];
    bool trace=sr_e1_should_trace(index);bool monitor=!trace&&sr_e1_should_monitor(meta->symbol);
    pending->gl_symbol=sr_e1_gl_active()?sr_e1_gl_symbol(meta->symbol):0;
    if(!trace&&!monitor&&!pending->gl_symbol){
        errno=entry_errno; return sr_e1_targets_storage[index];
    }
    sr_e1_tls.in_logger=1;
    pending->traced=trace?1u:2u;
    if(trace || pending->gl_symbol) pending->thread=sr_e1_thread();
    if(trace) pending->sequence=sr_e1_tls.sequence++;
    if(pending->gl_symbol) pending->gl_sequence=sr_e1_tls.gl_sequence++;
    uint32_t max_word=0;
    for (uint32_t arg=0;arg<meta->argument_count;++arg) {
        uint32_t end=meta->argument_word[arg]+meta->argument_width[arg]; if(end>max_word)max_word=end;
    }
    pending->word_count=max_word;
    if (meta->variadic_mode) {
        struct sr_e1_frame_words source = {saved, incoming_sp};
        if (!sr_e1_variadic_collect(meta, sr_e1_read_frame_word, &source, NULL,
                                   pending->words, &pending->variadic)) {
            pending->flags |= 1u; atomic_fetch_add(&sr_e1_capture_errors, 1);
        }
    } else {
        struct sr_e1_frame_words source = {saved, incoming_sp};
        for (uint32_t word=0;word<max_word;++word)
            if (!sr_e1_read_frame_word(&source, word, &pending->words[word])) {
                pending->flags |= 1u; atomic_fetch_add(&sr_e1_capture_errors, 1); break;
            }
    }
    for (uint32_t n=0;trace&&n<meta->buffer_count;++n) {
        const struct sr_e1_buffer_rule *rule=&meta->buffers[n];
        if (rule->phase==SR_E1_PHASE_PRE && pending->pre_count<SR_E1_MAX_BUFFERS) {
            bool format_payload = sr_e1_capture_payloads && meta->variadic_mode &&
                &sr_e1_format_payload_capture && sr_e1_format_payload_capture == 1u &&
                rule->argument == meta->format_argument;
            if (!sr_e1_capture_buffer(pending,rule,0,&pending->pre[pending->pre_count],
                    format_payload ? &pending->pre_snapshots[pending->pre_count] : NULL)) { pending->flags|=1u; atomic_fetch_add(&sr_e1_capture_errors,1); }
            else ++pending->pre_count;
        }
    }
    for (unsigned i = 0; trace && i < pending->variadic.count; ++i) {
        const struct sr_e1_variadic_buffer *b = &pending->variadic.buffers[i];
        if (b->phase != SR_E1_PHASE_PRE) continue;
        if (!sr_e1_capture_variadic(pending, b, 0, &pending->pre[pending->pre_count], NULL)) {
            pending->flags |= 1u; atomic_fetch_add(&sr_e1_capture_errors, 1);
        } else ++pending->pre_count;
    }
    sr_e1_tls.in_logger=0; errno=entry_errno; return sr_e1_targets_storage[index];
}

uintptr_t sr_e1_after(uint32_t index, const uint32_t *saved) {
    int target_errno=errno;
    if (!sr_e1_tls.depth) sr_e1_fail(21);
    struct sr_e1_pending *pending=&sr_e1_tls.pending[--sr_e1_tls.depth];
    if (pending->index!=index) sr_e1_fail(22);
    uintptr_t return_lr=pending->return_lr;
    if(!pending->traced && !pending->gl_symbol){errno=target_errno;return return_lr;}
    sr_e1_tls.in_logger=1;
    const struct sr_e1_meta *meta=&sr_e1_metas[index];
    uint64_t result=(uint64_t)saved[0];
    if (meta->result_words == 2u) result|=(uint64_t)saved[1]<<32;
    if(pending->gl_symbol){
        struct sr_e1_gl_row row={.symbol=pending->gl_symbol,.thread=pending->thread,
            .sequence=pending->gl_sequence,.timestamp_ns=sr_e1_now(),
            .word_count=meta->argument_count,.result=saved[0],.error_number=target_errno};
        for(uint32_t arg=0;arg<meta->argument_count && arg<9;++arg)
            row.words[arg]=sr_e1_arg_word(pending,arg);
        pthread_mutex_lock(&sr_e1_write_lock);
        row.phase=sr_e1_gl_phase;
        if(!atomic_load(&sr_e1_trace_paused) && !atomic_load(&sr_e1_trace_full) &&
           !sr_e1_gl_append(&sr_e1_gl,&row)) atomic_fetch_add(&sr_e1_capture_errors,1);
        pthread_mutex_unlock(&sr_e1_write_lock);
    }
    if(!pending->traced){sr_e1_tls.in_logger=0;errno=target_errno;return return_lr;}
    if(pending->traced==2u){sr_e1_anomaly(pending,result,target_errno);sr_e1_tls.in_logger=0;errno=target_errno;return return_lr;}
    struct sr_e1_buffer_record post[SR_E1_MAX_BUFFERS]; uint32_t post_count=0;
    uint8_t *snapshots[SR_E1_MAX_BUFFERS] = {0};
    for (uint32_t n=0;n<meta->buffer_count;++n) {
        const struct sr_e1_buffer_rule *rule=&meta->buffers[n];
        if(rule->phase==SR_E1_PHASE_POST && post_count<SR_E1_MAX_BUFFERS) {
            if(!sr_e1_capture_buffer(pending,rule,result,&post[post_count],
                                     sr_e1_capture_payloads ? &snapshots[post_count] : NULL)) {
                free(snapshots[post_count]); snapshots[post_count] = NULL;
                pending->flags|=1u; atomic_fetch_add(&sr_e1_capture_errors,1);
            }
            else ++post_count;
        }
    }
    for (unsigned i = 0; i < pending->variadic.count; ++i) {
        const struct sr_e1_variadic_buffer *b = &pending->variadic.buffers[i];
        if (b->phase != SR_E1_PHASE_POST) continue;
        if (!sr_e1_capture_variadic(pending, b, (int32_t)result, &post[post_count],
                                   sr_e1_capture_payloads ? &snapshots[post_count] : NULL)) {
            free(snapshots[post_count]); snapshots[post_count] = NULL;
            pending->flags |= 1u; atomic_fetch_add(&sr_e1_capture_errors, 1);
        } else ++post_count;
    }
    sr_e1_emit(pending,result,target_errno,post,snapshots,post_count,meta->timestamp?sr_e1_now():0);
    for (uint32_t i = 0; i < SR_E1_MAX_BUFFERS; ++i) free(pending->pre_snapshots[i]);
    for (uint32_t i = 0; i < post_count; ++i) free(snapshots[i]);
    sr_e1_tls.in_logger=0; errno=target_errno; return return_lr;
}

static const char *sr_e1_basename(const char *path) { const char *slash=strrchr(path,'/'); return slash?slash+1:path; }

struct sr_e1_find { struct sr_e1_image mb; struct sr_e1_image fmod; };
static int sr_e1_find_image(struct dl_phdr_info *info, size_t size, void *opaque) {
    (void)size; struct sr_e1_find *find=(struct sr_e1_find *)opaque; const char *base=sr_e1_basename(info->dlpi_name);
    struct sr_e1_image *out=NULL;
    if(!strcmp(base,"libMBExpMobile.so"))out=&find->mb; else if(!strcmp(base,"libfmodex.so"))out=&find->fmod;
    if(out){out->name=base;out->base=info->dlpi_addr;out->phdr=(const Elf32_Phdr *)info->dlpi_phdr;out->phnum=info->dlpi_phnum;}
    return 0;
}

static uintptr_t sr_e1_dynamic_pointer(const struct sr_e1_image *image, Elf32_Addr value) {
    uintptr_t raw=(uintptr_t)value;
    for(Elf32_Half i=0;i<image->phnum;++i){const Elf32_Phdr *p=&image->phdr[i];if(p->p_type!=PT_LOAD)continue;
        uintptr_t start=image->base+p->p_vaddr,end=start+p->p_memsz;if(raw>=start&&raw<end)return raw;
        if(raw>=p->p_vaddr&&raw<p->p_vaddr+p->p_memsz)return image->base+raw;}
    return image->base+raw;
}

static int sr_e1_protection(const struct sr_e1_image *image, uintptr_t address) {
    int prot=PROT_READ;
    for(Elf32_Half i=0;i<image->phnum;++i){const Elf32_Phdr *p=&image->phdr[i];if(p->p_type==PT_LOAD&&address>=image->base+p->p_vaddr&&address<image->base+p->p_vaddr+p->p_memsz){prot=0;if(p->p_flags&PF_R)prot|=PROT_READ;if(p->p_flags&PF_W)prot|=PROT_WRITE;if(p->p_flags&PF_X)prot|=PROT_EXEC;}}
    for(Elf32_Half i=0;i<image->phnum;++i){const Elf32_Phdr *p=&image->phdr[i];if(p->p_type==PT_GNU_RELRO&&address>=image->base+p->p_vaddr&&address<image->base+p->p_vaddr+p->p_memsz)prot&=~PROT_WRITE;}
    return prot;
}

static int sr_e1_meta_index(const char *symbol) {
    uint32_t low=0,high=sr_e1_meta_count;
    while(low<high){uint32_t mid=low+(high-low)/2;int cmp=strcmp(symbol,sr_e1_metas[mid].symbol);if(cmp<0)high=mid;else if(cmp>0)low=mid+1;else return (int)mid;}
    return -1;
}

struct sr_e1_exec_query { uintptr_t address; bool executable; };
static int sr_e1_find_executable(struct dl_phdr_info *info, size_t size, void *opaque) {
    (void)size; struct sr_e1_exec_query *query=(struct sr_e1_exec_query *)opaque;
    for(Elf32_Half i=0;i<info->dlpi_phnum;++i){const Elf32_Phdr *p=(const Elf32_Phdr *)&info->dlpi_phdr[i];
        if(p->p_type==PT_LOAD&&(p->p_flags&PF_X)&&query->address>=info->dlpi_addr+p->p_vaddr&&query->address<info->dlpi_addr+p->p_vaddr+p->p_memsz){query->executable=true;return 1;}}
    return 0;
}

static bool sr_e1_executable_target(void *target) {
    struct sr_e1_exec_query query={(uintptr_t)target&~(uintptr_t)1u,false};
    dl_iterate_phdr(sr_e1_find_executable,&query); return query.executable;
}

static bool sr_e1_patch_rel(const struct sr_e1_image *image, const Elf32_Rel *rels, uint32_t count,
                            const Elf32_Sym *symbols, const char *strings) {
    long page_size=sysconf(_SC_PAGESIZE); if(page_size<=0)return false;
    for(uint32_t n=0;n<count;++n){uint32_t type=ELF32_R_TYPE(rels[n].r_info);if(type!=R_ARM_JUMP_SLOT&&type!=R_ARM_GLOB_DAT)continue;
        uint32_t symbol_index=ELF32_R_SYM(rels[n].r_info);const char *name=strings+symbols[symbol_index].st_name;int index=sr_e1_meta_index(name);if(index<0)continue;
        if(!(sr_e1_metas[index].image_mask&image->bit))continue;
        uintptr_t slot=image->base+rels[n].r_offset;
        void *target=*(void **)slot;if(!target||!sr_e1_executable_target(target))return false;
        if(sr_e1_targets_storage[index]&&sr_e1_targets_storage[index]!=target)return false;sr_e1_targets_storage[index]=target;
        sr_e1_memberships[index]|=image->bit;++sr_e1_observed_relocations;
        if(sr_e1_metas[index].trace_policy==SR_E1_TRACE_PASSTHROUGH) {
            if(!sr_e1_gl_active() || !sr_e1_gl_symbol(name))continue;
            ++sr_e1_gl_patched_relocations;
        }
        uintptr_t page=slot&~((uintptr_t)page_size-1u);int original=sr_e1_protection(image,slot);
        if(mprotect((void *)page,(size_t)page_size,PROT_READ|PROT_WRITE)!=0)return false;
        *(void **)slot=sr_e1_metas[index].wrapper;
        __builtin___clear_cache((char *)slot,(char *)(slot+sizeof(void *)));
        if(mprotect((void *)page,(size_t)page_size,original)!=0)return false;
        ++sr_e1_patched_relocations;
    }
    return true;
}

static bool sr_e1_patch_image(const struct sr_e1_image *image) {
    const Elf32_Dyn *dynamic=NULL;
    for(Elf32_Half i=0;i<image->phnum;++i)if(image->phdr[i].p_type==PT_DYNAMIC)dynamic=(const Elf32_Dyn *)(image->base+image->phdr[i].p_vaddr);
    if(!dynamic)return false;
    Elf32_Addr symtab=0,strtab=0,rel=0,jmprel=0;uint32_t relsz=0,relent=sizeof(Elf32_Rel),pltrelsz=0;
    for(const Elf32_Dyn *d=dynamic;d->d_tag!=DT_NULL;++d){switch(d->d_tag){case DT_SYMTAB:symtab=d->d_un.d_ptr;break;case DT_STRTAB:strtab=d->d_un.d_ptr;break;case DT_REL:rel=d->d_un.d_ptr;break;case DT_RELSZ:relsz=d->d_un.d_val;break;case DT_RELENT:relent=d->d_un.d_val;break;case DT_JMPREL:jmprel=d->d_un.d_ptr;break;case DT_PLTRELSZ:pltrelsz=d->d_un.d_val;break;default:break;}}
    if(!symtab||!strtab||relent!=sizeof(Elf32_Rel))return false;
    const Elf32_Sym *symbols=(const Elf32_Sym *)sr_e1_dynamic_pointer(image,symtab);const char *strings=(const char *)sr_e1_dynamic_pointer(image,strtab);
    if(rel&&!sr_e1_patch_rel(image,(const Elf32_Rel *)sr_e1_dynamic_pointer(image,rel),relsz/sizeof(Elf32_Rel),symbols,strings))return false;
    if(jmprel&&!sr_e1_patch_rel(image,(const Elf32_Rel *)sr_e1_dynamic_pointer(image,jmprel),pltrelsz/sizeof(Elf32_Rel),symbols,strings))return false;
    return true;
}

static bool sr_e1_all_memberships(void) {
    if(sr_e1_gl_active()) for(uint32_t i=0;i<sr_e1_meta_count;++i) {
        const struct sr_e1_meta *m=&sr_e1_metas[i];
        if(!sr_e1_gl_symbol(m->symbol))continue;
        if(m->argument_count>9 || m->variadic_mode)return false;
        for(uint32_t a=0;a<m->argument_count;++a)
            if(m->argument_word[a]!=a || m->argument_width[a]!=1)return false;
    }
    uint32_t count=0;for(uint32_t i=0;i<sr_e1_meta_count;++i){if((sr_e1_memberships[i]&sr_e1_metas[i].image_mask)!=sr_e1_metas[i].image_mask)return false;
        if(sr_e1_memberships[i]&SR_E1_IMAGE_MB)++count;if(sr_e1_memberships[i]&SR_E1_IMAGE_FMOD)++count;}
    return count==sr_e1_expected_memberships&&sr_e1_observed_relocations==sr_e1_expected_relocations&&
        sr_e1_patched_relocations==sr_e1_expected_interposed_relocations+sr_e1_gl_patched_relocations &&
        (!sr_e1_gl_active() || (&sr_e1_gl_expected_relocations &&
         sr_e1_gl_patched_relocations==sr_e1_gl_expected_relocations));
}

static bool sr_e1_open_trace(const ANativeActivity *activity) {
    const char *directory=activity->externalDataPath?activity->externalDataPath:activity->internalDataPath;if(!directory)return false;
    char path[1024];int length=snprintf(path,sizeof(path),"%s/sr-e1-reference.trace",directory);if(length<=0||(size_t)length>=sizeof(path))return false;
    int new_fd=open(path,O_RDWR|O_CREAT|O_TRUNC|O_CLOEXEC,0600);if(new_fd<0)return false;
    pthread_mutex_lock(&sr_e1_write_lock);
    if(sr_e1_trace_fd>=0)close(sr_e1_trace_fd);
    sr_e1_trace_fd=new_fd;
    sr_e1_trace_bytes=0; atomic_store(&sr_e1_trace_full, false); atomic_store(&sr_e1_trace_paused, false);
    atomic_store(&sr_e1_capture_errors,0);
    sr_e1_reset_sample_windows();
    sr_e1_start_ns=sr_e1_now();struct sr_e1_header header;memset(&header,0,sizeof(header));memcpy(header.magic,SR_E1_HEADER_MAGIC,7);
    sr_e1_capture_payloads = &sr_e1_payload_capture && sr_e1_payload_capture == 1;
    if (sr_e1_capture_payloads) {
        char payload_path[1024];
        int n = snprintf(payload_path, sizeof(payload_path), "%s/sr-e2-payloads-%llu.bin", directory,
                         (unsigned long long)sr_e1_start_ns);
        if (n <= 0 || (size_t)n >= sizeof(payload_path) ||
            !sr_e2_payload_open(&sr_e1_payloads, payload_path, sr_e1_ledger_id)) {
            pthread_mutex_unlock(&sr_e1_write_lock); return false;
        }
    }
    if(sr_e1_gl_active()) {
        char gl_path[1024];
        int n=snprintf(gl_path,sizeof(gl_path),"%s/sr-e1-gl.bin",directory);
        void *egl=dlopen("libEGL.so",RTLD_NOW|RTLD_LOCAL);
        void *gles=dlopen("libGLESv2.so",RTLD_NOW|RTLD_LOCAL);
        struct sr_e1_gl_api api={
            .current_context=egl?(void *(*)(void))dlsym(egl,"eglGetCurrentContext"):NULL,
            .framebuffer_status=gles?(uint32_t (*)(uint32_t))dlsym(gles,"glCheckFramebufferStatus"):NULL};
        if(n<=0 || (size_t)n>=sizeof(gl_path) || !sr_e1_gl_open(&sr_e1_gl,gl_path,sr_e1_ledger_id,api)) {
            pthread_mutex_unlock(&sr_e1_write_lock); return false;
        }
    }
    header.version=1;header.header_size=sizeof(header);memcpy(header.ledger_id,sr_e1_ledger_id,32);header.start_ns=sr_e1_start_ns;header.meta_count=sr_e1_meta_count;
    bool ok=sr_e1_write_record_locked(&header,sizeof(header));
    pthread_mutex_unlock(&sr_e1_write_lock);
    return ok;
}

static bool sr_e1_socket_write(int fd, const void *data_value, size_t size) {
    const uint8_t *data=(const uint8_t *)data_value;
    while(size){ssize_t count=send(fd,data,size,MSG_NOSIGNAL);if(count<0&&errno==EINTR)continue;if(count<=0)return false;data+=(size_t)count;size-=(size_t)count;}
    return true;
}

static bool sr_e1_socket_line(int fd, char *line, size_t capacity) {
    size_t used=0;
    while(used+1<capacity){char value;ssize_t count=recv(fd,&value,1,0);if(count<0&&errno==EINTR)continue;if(count!=1)return false;if(value=='\n'){line[used]='\0';return true;}if(value!='\r')line[used++]=value;}
    return false;
}

static bool sr_e1_valid_token(const char *token) {
    if(strlen(token)!=64u)return false;
    for(size_t i=0;i<64u;++i)if(!((token[i]>='0'&&token[i]<='9')||(token[i]>='a'&&token[i]<='f')))return false;
    return true;
}

static bool sr_e1_token_matches(const char *token) {
    unsigned difference=0;
    pthread_mutex_lock(&sr_e1_control_lock);
    for(size_t i=0;i<64u;++i)difference|=(unsigned)(uint8_t)(token[i]^sr_e1_control_token[i]);
    difference|=(unsigned)(uint8_t)(token[64]^sr_e1_control_token[64]);
    pthread_mutex_unlock(&sr_e1_control_lock);
    return difference==0;
}

static bool sr_e1_start_token(const char *token) {
    bool accepted=false;
    pthread_mutex_lock(&sr_e1_control_lock);
    if(sr_e1_control_token_ready){
        unsigned difference=0;for(size_t i=0;i<65u;++i)difference|=(unsigned)(uint8_t)(token[i]^sr_e1_control_token[i]);
        accepted=difference==0;
    }else if(sr_e1_control_capture_window){
        memcpy(sr_e1_control_token,token,65);sr_e1_control_token_ready=true;accepted=true;
        pthread_cond_broadcast(&sr_e1_control_condition);
    }
    pthread_mutex_unlock(&sr_e1_control_lock);return accepted;
}

static void sr_e1_control_status(char output[128]) {
    pthread_mutex_lock(&sr_e1_write_lock);
    uint64_t bytes=sr_e1_trace_bytes;
    unsigned paused=atomic_load(&sr_e1_trace_paused)?1u:0u;
    unsigned full=atomic_load(&sr_e1_trace_full)?1u:0u;
    unsigned errors=atomic_load(&sr_e1_capture_errors);
    pthread_mutex_unlock(&sr_e1_write_lock);
    (void)snprintf(output,128,"OK %llu %u %u %u\n",(unsigned long long)bytes,paused,full,errors);
}

static bool sr_e1_finish_activity_task(void) {
    /* _exit alone leaves Android's activity task available for relaunch.
       Finish only our own task before ending this authenticated game process. */
    if (!sr_e1_activity_vm || !sr_e1_activity_object) return false;
    JNIEnv *env = NULL;
    if ((*sr_e1_activity_vm)->AttachCurrentThread(sr_e1_activity_vm, &env, NULL) != JNI_OK) return false;
    jclass type = (*env)->GetObjectClass(env, sr_e1_activity_object);
    jmethodID finish = type ? (*env)->GetMethodID(env, type, "finishAndRemoveTask", "()V") : NULL;
    if (finish) (*env)->CallVoidMethod(env, sr_e1_activity_object, finish);
    bool ok = finish && !(*env)->ExceptionCheck(env);
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    if (type) (*env)->DeleteLocalRef(env, type);
    (*sr_e1_activity_vm)->DetachCurrentThread(sr_e1_activity_vm);
    return ok;
}

static void sr_e1_control_client(int client) {
    char line[256];
    if(!sr_e1_socket_line(client,line,sizeof(line)))return;
    char *save=NULL;char *token=strtok_r(line," ",&save);char *command=strtok_r(NULL," ",&save);
    if(token&&command&&!strcmp(command,"START")&&!strtok_r(NULL," ",&save)&&sr_e1_valid_token(token)){
        if(sr_e1_start_token(token))(void)sr_e1_socket_write(client,"OK\n",3);
        else (void)sr_e1_socket_write(client,"ERR LATE\n",9);
        return;
    }
    if(!token||!command||!sr_e1_valid_token(token)||!sr_e1_token_matches(token)){(void)sr_e1_socket_write(client,"ERR AUTH\n",9);return;}
    if(!strcmp(command,"STATUS")&&!strtok_r(NULL," ",&save)){
        char output[128];sr_e1_control_status(output);(void)sr_e1_socket_write(client,output,strlen(output));return;
    }
    if(!strcmp(command,"PROCESS")&&!strtok_r(NULL," ",&save)){
        char output[64];int size=snprintf(output,sizeof(output),"OK %ld %ld\n",(long)getpid(),(long)getuid());
        if(size>0&&(size_t)size<sizeof(output))(void)sr_e1_socket_write(client,output,(size_t)size);
        return;
    }
    if(!strcmp(command,"EXIT")&&!strtok_r(NULL," ",&save)){
        /* Only the authenticated reference host may end THIS game process.
           It first freezes and durably retains both streams outside this
           process. Never run worker shutdown or discard an active capture. */
        if(!atomic_load(&sr_e1_trace_paused)){(void)sr_e1_socket_write(client,"ERR ACTIVE\n",11);return;}
        if(!sr_e1_finish_activity_task()){(void)sr_e1_socket_write(client,"ERR TASK\n",9);return;}
        if(sr_e1_socket_write(client,"OK\n",3))_exit(EXIT_SUCCESS);
        return;
    }
    if(!strcmp(command,"MARK")){
        char *value_text=strtok_r(NULL," ",&save);char *end=NULL;errno=0;unsigned long value=value_text?strtoul(value_text,&end,10):0;
        if(!value_text||errno||!end||*end||value>UINT32_MAX||strtok_r(NULL," ",&save)){(void)sr_e1_socket_write(client,"ERR COMMAND\n",12);return;}
        pthread_mutex_lock(&sr_e1_write_lock);
        if(!atomic_load(&sr_e1_trace_paused)&&!atomic_load(&sr_e1_trace_full))sr_e1_emit_event_locked(SR_E1_EVENT_MARK,(uint32_t)value);
        sr_e1_gl_phase=(uint32_t)value;
        sr_e1_reset_sample_windows();
        pthread_mutex_unlock(&sr_e1_write_lock);
        (void)sr_e1_socket_write(client,"OK\n",3);return;
    }
    if(!strcmp(command,"FREEZE")&&!strtok_r(NULL," ",&save)){
        pthread_mutex_lock(&sr_e1_write_lock);
        if(!atomic_load(&sr_e1_trace_paused)&&!atomic_load(&sr_e1_trace_full))sr_e1_emit_event_locked(SR_E1_EVENT_MARK,UINT32_MAX);
        atomic_store(&sr_e1_trace_paused,true);if(sr_e1_trace_fd>=0)(void)fsync(sr_e1_trace_fd);
        if (sr_e1_capture_payloads && !sr_e1_payloads.finished && !atomic_load(&sr_e1_capture_errors) &&
            !atomic_load(&sr_e1_trace_full) && !sr_e2_payload_finish(&sr_e1_payloads))
            atomic_fetch_add(&sr_e1_capture_errors, 1);
        if(sr_e1_gl_active() && !sr_e1_gl_finish(&sr_e1_gl)) atomic_fetch_add(&sr_e1_capture_errors,1);
        pthread_mutex_unlock(&sr_e1_write_lock);
        char output[128];sr_e1_control_status(output);(void)sr_e1_socket_write(client,output,strlen(output));return;
    }
    if(!strcmp(command,"GL_STATUS")&&!strtok_r(NULL," ",&save)){
        char output[96];pthread_mutex_lock(&sr_e1_write_lock);
        int n=snprintf(output,sizeof(output),"OK %u %llu %u %u\n",sr_e1_gl_active(),
            (unsigned long long)sr_e1_gl.bytes,sr_e1_gl.complete,sr_e1_gl.failed);
        pthread_mutex_unlock(&sr_e1_write_lock);
        if(n>0 && (size_t)n<sizeof(output))(void)sr_e1_socket_write(client,output,(size_t)n);return;
    }
    bool gl_read = !strcmp(command,"READ_GL");
    bool payload_read = !strcmp(command,"READ_PAYLOADS");
    if(!strcmp(command,"READ") || payload_read || gl_read){
        char *offset_text=strtok_r(NULL," ",&save);char *length_text=strtok_r(NULL," ",&save);char *offset_end=NULL,*length_end=NULL;errno=0;
        unsigned long long offset=offset_text?strtoull(offset_text,&offset_end,10):0;unsigned long length=length_text?strtoul(length_text,&length_end,10):0;
        if(!offset_text||!length_text||errno||!offset_end||*offset_end||!length_end||*length_end||!length||length>SR_E1_CONTROL_MAX_READ||strtok_r(NULL," ",&save)||!atomic_load(&sr_e1_trace_paused)){
            (void)sr_e1_socket_write(client,"ERR COMMAND\n",12);return;
        }
        uint8_t *bytes=(uint8_t *)malloc(length);if(!bytes){(void)sr_e1_socket_write(client,"ERR MEMORY\n",11);return;}
        pthread_mutex_lock(&sr_e1_write_lock);
        uint64_t total = gl_read ? sr_e1_gl.bytes : payload_read ? sr_e1_payloads.bytes : sr_e1_trace_bytes;
        int fd = gl_read ? sr_e1_gl.fd : payload_read ? sr_e1_payloads.fd : sr_e1_trace_fd;
        unsigned complete = gl_read ? sr_e1_gl.complete : sr_e1_capture_payloads && sr_e1_payloads.finished;
        unsigned errors = atomic_load(&sr_e1_capture_errors) + (gl_read ? (unsigned)sr_e1_gl.failed : (unsigned)sr_e1_payloads.failed);
        uint64_t available=offset<total?total-offset:0;if(available>length)available=length;
        ssize_t count=available&&fd>=0?pread(fd,bytes,(size_t)available,(off_t)offset):0;pthread_mutex_unlock(&sr_e1_write_lock);
        if(count<0){free(bytes);(void)sr_e1_socket_write(client,"ERR READ\n",9);return;}
        char header[96];int header_length=(payload_read || gl_read) ?
            snprintf(header,sizeof(header),"OK %zd %llu %u %u\n",count,(unsigned long long)total,complete,errors) :
            snprintf(header,sizeof(header),"OK %zd\n",count);
        if(header_length>0&&(size_t)header_length<sizeof(header)&&sr_e1_socket_write(client,header,(size_t)header_length)&&count>0)(void)sr_e1_socket_write(client,bytes,(size_t)count);
        free(bytes);return;
    }
    (void)sr_e1_socket_write(client,"ERR COMMAND\n",12);
}

static void *sr_e1_control_main(void *unused) {
    (void)unused;int server=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);if(server<0)return NULL;
    int enabled=1;(void)setsockopt(server,SOL_SOCKET,SO_REUSEADDR,&enabled,sizeof(enabled));
    struct sockaddr_in address;memset(&address,0,sizeof(address));address.sin_family=AF_INET;address.sin_port=htons(SR_E1_CONTROL_PORT);address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    if(bind(server,(struct sockaddr *)&address,sizeof(address))||listen(server,4)){close(server);pthread_mutex_lock(&sr_e1_control_lock);pthread_cond_broadcast(&sr_e1_control_condition);pthread_mutex_unlock(&sr_e1_control_lock);return NULL;}
    pthread_mutex_lock(&sr_e1_control_lock);sr_e1_control_server_ready=true;pthread_cond_broadcast(&sr_e1_control_condition);pthread_mutex_unlock(&sr_e1_control_lock);
    for(;;){int client=accept4(server,NULL,NULL,SOCK_CLOEXEC);if(client<0){if(errno==EINTR)continue;break;}sr_e1_control_client(client);close(client);}
    close(server);return NULL;
}

static bool sr_e1_start_control_server(ANativeActivity *activity) {
    if (!sr_e1_activity_object) {
        sr_e1_activity_vm = activity->vm;
        sr_e1_activity_object = (*activity->env)->NewGlobalRef(activity->env, activity->clazz);
        if (!sr_e1_activity_object) return false;
    }
    JNIEnv *env=activity->env;jclass activity_class=(*env)->GetObjectClass(env,activity->clazz);if(!activity_class)return false;
    jmethodID get_intent=(*env)->GetMethodID(env,activity_class,"getIntent","()Landroid/content/Intent;");
    jobject intent=get_intent?(*env)->CallObjectMethod(env,activity->clazz,get_intent):NULL;
    jclass intent_class=intent?(*env)->GetObjectClass(env,intent):NULL;
    jmethodID get_boolean=intent_class?(*env)->GetMethodID(env,intent_class,"getBooleanExtra","(Ljava/lang/String;Z)Z"):NULL;
    jstring gl_key=(*env)->NewStringUTF(env,"com.armport.sr.GL_DIAGNOSTICS");
    if(!get_boolean || !gl_key || (*env)->ExceptionCheck(env))sr_e1_fail(30);
    sr_e1_gl_requested=(*env)->CallBooleanMethod(env,intent,get_boolean,gl_key,JNI_FALSE)==JNI_TRUE;
    if((*env)->ExceptionCheck(env))sr_e1_fail(30);
    (*env)->DeleteLocalRef(env,gl_key);
    jmethodID get_extra=intent_class?(*env)->GetMethodID(env,intent_class,"getStringExtra","(Ljava/lang/String;)Ljava/lang/String;"):NULL;
    jstring key=(*env)->NewStringUTF(env,"com.armport.sr.REFERENCE_TOKEN");
    jstring value=(intent&&get_extra&&key)?(jstring)(*env)->CallObjectMethod(env,intent,get_extra,key):NULL;
    if((*env)->ExceptionCheck(env)){(*env)->ExceptionClear(env);value=NULL;}
    const char *token=value?(*env)->GetStringUTFChars(env,value,NULL):NULL;
    if(token&&sr_e1_valid_token(token))(void)sr_e1_start_token(token);
    if(token)(*env)->ReleaseStringUTFChars(env,value,token);if(value)(*env)->DeleteLocalRef(env,value);if(key)(*env)->DeleteLocalRef(env,key);
    if(intent_class)(*env)->DeleteLocalRef(env,intent_class);if(intent)(*env)->DeleteLocalRef(env,intent);(*env)->DeleteLocalRef(env,activity_class);
    if(!atomic_exchange(&sr_e1_control_started,true)){pthread_t thread;if(!pthread_create(&thread,NULL,sr_e1_control_main,NULL))pthread_detach(thread);else atomic_store(&sr_e1_control_started,false);}
    struct timespec deadline;if(clock_gettime(CLOCK_REALTIME,&deadline)!=0)return false;deadline.tv_sec+=SR_E1_CONTROL_START_SECONDS;
    pthread_mutex_lock(&sr_e1_control_lock);
    while((!sr_e1_control_token_ready||!sr_e1_control_server_ready)&&atomic_load(&sr_e1_control_started)){
        int result=pthread_cond_timedwait(&sr_e1_control_condition,&sr_e1_control_lock,&deadline);if(result==ETIMEDOUT)break;
    }
    bool capture=sr_e1_control_token_ready&&sr_e1_control_server_ready;sr_e1_control_capture_window=false;
    pthread_mutex_unlock(&sr_e1_control_lock);return capture;
}

typedef void (*sr_e1_on_create_fn)(ANativeActivity *, void *, size_t);

__attribute__((visibility("default")))
void ANativeActivity_onCreate(ANativeActivity *activity, void *saved_state, size_t saved_state_size) {
    int incoming_errno = errno;
    if(sr_e1_meta_count>1024u)sr_e1_fail(10);
    bool capture=sr_e1_start_control_server(activity);
    Dl_info self;if(!dladdr((void *)&ANativeActivity_onCreate,&self)||!self.dli_fname)sr_e1_fail(2);
    const char *slash=strrchr(self.dli_fname,'/');if(!slash)sr_e1_fail(2);
    char path[1024];size_t directory=(size_t)(slash-self.dli_fname+1);if(directory+strlen("libMBExpMobile.so")+1>sizeof(path))sr_e1_fail(3);
    memcpy(path,self.dli_fname,directory);strcpy(path+directory,"libMBExpMobile.so");
    void *reference=dlopen(path,RTLD_NOW|RTLD_LOCAL);if(!reference)sr_e1_fail(4);
    sr_e1_on_create_fn original=(sr_e1_on_create_fn)dlsym(reference,"ANativeActivity_onCreate");if(!original)sr_e1_fail(9);
    if(!capture){errno=incoming_errno;original(activity,saved_state,saved_state_size);return;}
    if(!sr_e1_open_trace(activity))sr_e1_fail(1);
    struct sr_e1_find find;memset(&find,0,sizeof(find));find.mb.bit=SR_E1_IMAGE_MB;find.fmod.bit=SR_E1_IMAGE_FMOD;dl_iterate_phdr(sr_e1_find_image,&find);
    if(!find.mb.phdr||!find.fmod.phdr)sr_e1_fail(5);
    if(!sr_e1_patch_image(&find.mb))sr_e1_fail(6);
    if(!sr_e1_patch_image(&find.fmod))sr_e1_fail(7);
    if(!sr_e1_all_memberships())sr_e1_fail(8);
    errno = &sr_e1_entry_errno_seed_enabled && sr_e1_entry_errno_seed_enabled == 1u ?
        sr_e1_entry_errno_seed : incoming_errno;
    sr_e1_emit_event(SR_E1_EVENT_ENTER, &sr_e1_entry_errno_seed_enabled && sr_e1_entry_errno_seed_enabled == 1u ?
        (uint32_t)sr_e1_entry_errno_seed : 0);
    original(activity,saved_state,saved_state_size);sr_e1_emit_event(SR_E1_EVENT_EXIT,0);
    uint32_t errors=atomic_load(&sr_e1_capture_errors);if(errors)sr_e1_emit_event(SR_E1_EVENT_ERROR,errors);
}
