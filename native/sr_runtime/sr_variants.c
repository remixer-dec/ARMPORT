/* Optional feature-variant edits of translated text (sr_variants.h). */

#include "sr_runtime_internal.h"
#include "sr_variants.h"

#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef HWCAP_FLAGM
#define HWCAP_FLAGM (1UL << 27)
#endif

#ifdef SR_VARIANTS_TEST
/* Runtime tests choose the CPU features the apply path sees. */
unsigned long sr_variants_test_hwcap = HWCAP_FLAGM;
static unsigned long sr_variants_hwcap(void) { return sr_variants_test_hwcap; }
#else
static unsigned long sr_variants_hwcap(void) { return getauxval(AT_HWCAP); }
#endif

static const struct sr_fv_table *(*sr_fv_lookup)(const char *library);
static bool sr_fv_bound;

/* Called with sr_initialize_lock held, once per process. The helper is
   never closed: the tables live in it. */
static void sr_variants_bind(void) {
    if (sr_fv_bound) return;
    sr_fv_bound = true;
    const char *setting = getenv(SR_FV_SETTING);
    if (setting != NULL && strcmp(setting, "off") == 0) {
        sr_log(SR_LOG_INFO, "feature variants: off by setting");
        return;
    }
    void *helper = dlopen(SR_FV_LIBRARY, RTLD_NOW | RTLD_LOCAL);
    if (helper == NULL) return;  /* not packaged: the baseline stays */
    unsigned (*abi)(void) = (unsigned (*)(void))dlsym(helper, SR_FV_ABI_SYMBOL);
    const struct sr_fv_table *(*lookup)(const char *) =
        (const struct sr_fv_table *(*)(const char *))dlsym(helper, SR_FV_TABLE_SYMBOL);
    if (abi == NULL || lookup == NULL || abi() != SR_FV_ABI) {
        sr_log(SR_LOG_WARN, "feature variants: helper has a different ABI; baseline kept");
        dlclose(helper);
        return;
    }
    sr_fv_lookup = lookup;
}

static const char *sr_fv_feature_name(uint32_t feature) {
    return feature == SR_FV_FEATURE_FLAGM ? "flagm" :
           feature == SR_FV_FEATURE_IDENTITY ? "identity" : "unknown";
}

/* Reason a table may not be applied to `text`, or NULL. */
static const char *sr_fv_reject(const struct sr_fv_table *table, const uint8_t *text,
                                uint64_t text_size) {
    if (table->abi != SR_FV_ABI) return "table ABI";
    if (table->text_size != text_size) return "text size differs";
    if (table->feature == SR_FV_FEATURE_FLAGM) {
        if ((sr_variants_hwcap() & HWCAP_FLAGM) == 0) return "CPU lacks FlagM";
    } else if (table->feature != SR_FV_FEATURE_IDENTITY) {
        return "unknown feature";
    }
    if (table->edit_count == 0 || table->edits == NULL) return "empty table";
    uint64_t previous_end = 0;
    for (uint32_t index = 0; index < table->edit_count; ++index) {
        const struct sr_fv_edit *edit = &table->edits[index];
        const uint64_t end = (uint64_t)edit->offset + 4U * (uint64_t)edit->words;
        if (edit->words == 0 || edit->words > SR_FV_MAX_WORDS || edit->offset % 4U != 0 ||
            edit->offset < previous_end || end > text_size) return "edit outside text or unordered";
        if (memcmp(text + edit->offset, edit->expected, 4U * edit->words) != 0)
            return "expected words differ";
        if (table->feature == SR_FV_FEATURE_IDENTITY &&
            memcmp(edit->expected, edit->variant, 4U * edit->words) != 0)
            return "identity table changes words";
        previous_end = end;
    }
    return NULL;
}

/* Page-batched write: each run of pages is made writable (not executable),
   receives every edit inside it, and is restored before the next run. No
   translated code of this library can run yet (sr_rt_register has not
   published it), and every edit is complete within its run. */
static size_t sr_fv_write(const struct sr_fv_table *table, uint8_t *text, uint32_t *applied) {
    const uintptr_t page = (uintptr_t)sysconf(_SC_PAGESIZE);
    size_t pages = 0;
    for (uint32_t first = 0; first < table->edit_count;) {
        const struct sr_fv_edit *edit = &table->edits[first];
        uintptr_t low = (uintptr_t)(text + edit->offset) & ~(page - 1U);
        uintptr_t high = ((uintptr_t)(text + edit->offset) + 4U * edit->words + page - 1U) &
                         ~(page - 1U);
        uint32_t last = first + 1U;
        while (last < table->edit_count &&
               ((uintptr_t)(text + table->edits[last].offset) & ~(page - 1U)) <= high) {
            const struct sr_fv_edit *next = &table->edits[last++];
            const uintptr_t end = ((uintptr_t)(text + next->offset) + 4U * next->words +
                                   page - 1U) & ~(page - 1U);
            if (end > high) high = end;
        }
        if (mprotect((void *)low, high - low, PROT_READ | PROT_WRITE) != 0) {
            sr_log(SR_LOG_WARN, "feature variants: text not writable; later edits skipped");
            break;
        }
        for (uint32_t index = first; index < last; ++index) {
            const struct sr_fv_edit *write = &table->edits[index];
            memcpy(text + write->offset, write->variant, 4U * write->words);
        }
        __builtin___clear_cache((char *)low, (char *)high);
        if (mprotect((void *)low, high - low, PROT_READ | PROT_EXEC) != 0) {
            sr_trap_fatal(SR_FATAL_RUNTIME, "feature variant text protection", 0, NULL);
        }
        pages += (high - low) / page;
        *applied += last - first;
        first = last;
    }
    return pages;
}

/* Applies one table to one registering library, or returns why not. */
const char *sr_variants_apply_table(const struct sr_runtime_tables *tables,
                                    const struct sr_fv_table *table, uint32_t *applied,
                                    size_t *pages) {
    uint8_t *text = (uint8_t *)((intptr_t)tables->host_anchor + tables->translated_text_offset);
    const char *reason = sr_fv_reject(table, text, tables->translated_text_size);
    *applied = 0;
    *pages = 0;
    if (reason == NULL) *pages = sr_fv_write(table, text, applied);
    return reason;
}

void sr_variants_apply(const struct sr_runtime_tables *tables) {
    sr_variants_bind();
    if (sr_fv_lookup == NULL) return;
    const struct sr_fv_table *table = sr_fv_lookup(tables->library_name);
    if (table == NULL) return;
    uint32_t applied;
    size_t pages;
    const char *reason = sr_variants_apply_table(tables, table, &applied, &pages);
    if (reason != NULL) {
        sr_log(SR_LOG_WARN, "feature variants rejected: library=%s feature=%s reason=%s",
               tables->library_name, sr_fv_feature_name(table->feature), reason);
        return;
    }
    sr_log(SR_LOG_INFO, "feature variants applied: library=%s feature=%s edits=%u/%u dirty_pages=%zu",
           tables->library_name, sr_fv_feature_name(table->feature), applied, table->edit_count,
           pages);
}
