/* GL-owned addresses never cross the LP64/LP32 boundary. A shared staging
 * arena supplies immutable string copies and revocable buffer mapping leases.
 * The ordinary guest heap keeps its existing all-writable invariant. */
#include "sr_marshal.h"
#include "sr_hle_internal.h"

#include <dlfcn.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

/* Weak imports keep products without graphics linkable. Extension addresses
 * alone do not prove support: capabilities are checked in the current context. */
#define GL_IMPORT(result, alias, symbol, args) \
    extern result alias args __asm__(#symbol) __attribute__((weak))
GL_IMPORT(const unsigned char *, get_string, glGetString, (uint32_t));
GL_IMPORT(void, get_integer, glGetIntegerv, (uint32_t, int32_t *));
GL_IMPORT(void, get_parameter, glGetBufferParameteriv, (uint32_t, uint32_t, int32_t *));
GL_IMPORT(void, get_pointer, glGetBufferPointervOES, (uint32_t, uint32_t, void **));
GL_IMPORT(void *, map_buffer, glMapBufferOES, (uint32_t, uint32_t));
GL_IMPORT(unsigned char, unmap_buffer, glUnmapBufferOES, (uint32_t));
GL_IMPORT(void, delete_buffers, glDeleteBuffers, (int32_t, const uint32_t *));
GL_IMPORT(unsigned char, is_buffer, glIsBuffer, (uint32_t));
GL_IMPORT(void, bind_buffer, glBindBuffer, (uint32_t, uint32_t));
GL_IMPORT(void *, current_context, eglGetCurrentContext, (void));
GL_IMPORT(void *, current_display, eglGetCurrentDisplay, (void));
typedef void (*gl_proc)(void);
GL_IMPORT(gl_proc, get_proc, eglGetProcAddress, (const char *));
typedef void *(*map_range_fn)(uint32_t, intptr_t, intptr_t, uint32_t);
typedef unsigned char (*unmap_fn)(uint32_t);
typedef void (*pointer_fn)(uint32_t, uint32_t, void **);
typedef void (*buffer_data_fn)(uint32_t, intptr_t, const void *, uint32_t);
typedef void (*buffer_sub_data_fn)(uint32_t, intptr_t, intptr_t, const void *);

/* Upload GOT slots belong to each importing image, including legacy direct
 * callers. The shared runtime must not acquire its own upload relocation.
 * Resolve only the fallback lazily; the active importer edge still wins. */
static void *upload_target(const char *name) {
    return sr_hle_import_target(name, dlsym(RTLD_DEFAULT, name));
}

#define STRING_LIMIT (UINT32_C(1) << 20)
#define ARENA_PAGES ((SR_GUEST_STAGING_HI - SR_GUEST_STAGING_LO) / SR_WINDOW_GRANULE)
static unsigned char arena[ARENA_PAGES];
static pthread_mutex_t owned_lock = PTHREAD_MUTEX_INITIALIZER;

struct owned_span { uint32_t guest, bytes, pages; };
struct gl_mapping {
    struct owned_span span;
    uint32_t object;
    void *host;
    struct gl_mapping *next;
};
struct gl_shadow {
    uint32_t object, bytes;
    unsigned char *data;
    struct gl_shadow *next;
};
struct gl_group {
    unsigned contexts;
    _Atomic int shadow_unsafe;
    uint64_t external_writes;
    uint32_t marker; /* buffer name that proves an adopted share group */
    int unmarkable;
    struct gl_mapping *maps;
    struct gl_shadow *shadows;
};
static size_t shadow_bytes;
static unsigned shadow_nodes;
#define SHADOW_LIMIT ((size_t)(SR_GUEST_STAGING_HI - SR_GUEST_STAGING_LO))
#define SHADOW_NODE_LIMIT 65536u
struct gl_context {
    void *display, *native;
    uintptr_t display_token, token;
    struct gl_group *group;
    unsigned bindings;
    int pending;
    int adopted; /* created outside the observed EGL calls */
    struct gl_context *next;
};
struct gl_string {
    struct owned_span span;
    struct gl_string *next;
};
static struct gl_context *contexts;
static struct gl_string *strings;
static _Thread_local struct gl_context *bound_context;
static pthread_key_t context_key;
static pthread_once_t context_key_once = PTHREAD_ONCE_INIT;
static int context_key_error;
static int cpu_only_context(void);
static void retire_shadow(struct gl_shadow **);

static void observe_context(struct gl_group *group) {
    int safe = cpu_only_context(); /* GL queries are outside owned_lock. */
    if (safe) return;
    pthread_mutex_lock(&owned_lock);
    group->shadow_unsafe = 1;
    while (group->shadows) retire_shadow(&group->shadows);
    pthread_mutex_unlock(&owned_lock);
}

static void fail(struct sr_marshal_frame *f, uint32_t reason) {
    if (!f->status) f->status = reason;
}
static int unsupported(struct sr_marshal_frame *f) {
    fail(f, SR_TRAP_IMPORT_UNIMPLEMENTED); return 0;
}
static int frame_valid(struct sr_marshal_frame *f) {
    if (!f || f->status) return 0;
    if (!f->window || f->window != sr_rt_window_base()) {
        fail(f, SR_TRAP_WINDOW_RANGE); return 0;
    }
    return 1;
}

/* Lock held. Staging is the declared owner-storage range; never claim pages
 * already committed by another user of the window. All size arithmetic is wide. */
static struct owned_span acquire_span(struct sr_marshal_frame *f, uint32_t bytes) {
    struct owned_span empty = {0};
    uint64_t count = ((uint64_t)bytes + SR_WINDOW_GRANULE - 1) / SR_WINDOW_GRANULE;
    if (!bytes || count > ARENA_PAGES) { fail(f, SR_TRAP_WINDOW_RANGE); return empty; }
    unsigned run = 0;
    for (unsigned i = 0; i < ARENA_PAGES; ++i) {
        uint32_t guest = SR_GUEST_STAGING_LO + i * SR_WINDOW_GRANULE;
        run = arena[i] || sr_rt_window_readable(guest, SR_WINDOW_GRANULE) ? 0 : run + 1;
        if (run != count) continue;
        unsigned start = i + 1 - run;
        guest = SR_GUEST_STAGING_LO + start * SR_WINDOW_GRANULE;
        if (sr_rt_window_commit(guest, guest + run * SR_WINDOW_GRANULE, SR_PROT_READ_WRITE)) {
            fail(f, SR_TRAP_WINDOW_RANGE); return empty;
        }
        memset(arena + start, 1, run);
        return (struct owned_span){guest, bytes, run};
    }
    fail(f, SR_TRAP_WINDOW_RANGE); return empty;
}
static void release_span(struct sr_marshal_frame *f, struct owned_span span) {
    if (!span.guest) return;
    if (sr_rt_window_release(span.guest, span.guest + span.pages * SR_WINDOW_GRANULE)) {
        fail(f, SR_TRAP_WINDOW_RANGE); return; /* keep unavailable on OS failure */
    }
    memset(arena + (span.guest - SR_GUEST_STAGING_LO) / SR_WINDOW_GRANULE, 0, span.pages);
}
static void retire_map(struct sr_marshal_frame *f, struct gl_mapping **link) {
    struct gl_mapping *old = *link;
    *link = old->next;
    release_span(f, old->span);
    free(old);
}
static struct gl_mapping **find_map(struct gl_group *group, uint32_t object) {
    struct gl_mapping **link = &group->maps;
    while (*link && (*link)->object != object) link = &(*link)->next;
    return link;
}
static struct gl_shadow **find_shadow(struct gl_group *group, uint32_t object) {
    struct gl_shadow **link = &group->shadows;
    while (*link && (*link)->object != object) link = &(*link)->next;
    return link;
}
static void external_write(struct gl_group *group) {
    /* Lock held. Never wrap and make an in-flight proof appear current. */
    if (group->external_writes == UINT64_MAX) group->shadow_unsafe = 1;
    else ++group->external_writes;
}
static void retire_shadow(struct gl_shadow **link) {
    struct gl_shadow *s = *link;
    if (!s) return;
    *link = s->next; shadow_bytes -= s->bytes; --shadow_nodes; free(s->data); free(s);
}
/* Reserve the aggregate budget before allocating. The same owner abstraction
 * handles complete Data and SubData uploads, including deterministic NULL stores. */
static struct gl_shadow *new_shadow(struct sr_marshal_frame *f, uint32_t object,
                                     uint32_t bytes, const void *source) {
    if (f->status) return NULL;
    pthread_mutex_lock(&owned_lock);
    if (!bytes || bytes > SHADOW_LIMIT - shadow_bytes || shadow_nodes == SHADOW_NODE_LIMIT)
        fail(f, SR_TRAP_WINDOW_RANGE);
    else { shadow_bytes += bytes; ++shadow_nodes; }
    pthread_mutex_unlock(&owned_lock);
    if (f->status) return NULL;
    struct gl_shadow *s = calloc(1, sizeof(*s));
    unsigned char *data = calloc(1, bytes);
    if (!s || !data) {
        free(s); free(data);
        pthread_mutex_lock(&owned_lock); shadow_bytes -= bytes; --shadow_nodes;
        pthread_mutex_unlock(&owned_lock); fail(f, SR_TRAP_WINDOW_RANGE); return NULL;
    }
    *s = (struct gl_shadow){.object = object, .bytes = bytes, .data = data};
    if (source) memcpy(data, source, bytes);
    return s;
}
static struct gl_context *find_context(void *display, void *native) {
    for (struct gl_context *c = contexts; c; c = c->next)
        if (c->display == display && c->native == native) return c;
    return NULL;
}
static struct gl_context *add_context(struct sr_marshal_frame *f, void *display,
                                       void *native, struct gl_group *group) {
    struct gl_context *c = calloc(1, sizeof(*c));
    int new_group = group == NULL;
    if (!group) group = calloc(1, sizeof(*group));
    if (!c || !group) {
        free(c); if (new_group) free(group);
        fail(f, SR_TRAP_WINDOW_RANGE); return NULL;
    }
    *c = (struct gl_context){.display = display, .native = native, .group = group,
                            .next = contexts};
    contexts = c; ++group->contexts;
    return c;
}
/* Contexts stay alive after eglDestroyContext while current, per EGL. */
static void collect_context(struct sr_marshal_frame *f, struct gl_context *c) {
    if (!c || !c->pending || c->bindings) return;
    struct gl_context **link = &contexts;
    while (*link != c) link = &(*link)->next;
    *link = c->next;
    if (--c->group->contexts == 0) {
        while (c->group->maps) retire_map(f, &c->group->maps);
        while (c->group->shadows) retire_shadow(&c->group->shadows);
        free(c->group);
    }
    free(c);
}
static void context_thread_exit(void *raw) {
    struct gl_context *c = raw;
    struct sr_marshal_frame f = {.window = sr_rt_window_base()};
    pthread_mutex_lock(&owned_lock);
    bound_context = NULL;
    if (c) { --c->bindings; collect_context(&f, c); }
    pthread_mutex_unlock(&owned_lock);
}
static void make_context_key(void) { context_key_error = pthread_key_create(&context_key, context_thread_exit); }
/* Lock held. Keep SR bindings paired with explicit unbinds and thread exit. */
static void bind_context(struct sr_marshal_frame *f, struct gl_context *c) {
    if (bound_context == c) return;
    pthread_once(&context_key_once, make_context_key);
    if (context_key_error || pthread_setspecific(context_key, c)) {
        fail(f, SR_TRAP_WINDOW_RANGE); return;
    }
    struct gl_context *old = bound_context;
    if (old) --old->bindings;
    bound_context = c;
    if (c) ++c->bindings;
    collect_context(f, old);
}
/* Lock held. The driver reused this handle: the old context and its group are
 * gone. Another thread's stale binding may keep the empty record for a while. */
static void forget_adopted(struct sr_marshal_frame *f, struct gl_context *c) {
    c->native = NULL; c->pending = 1;
    while (c->group->maps) retire_map(f, &c->group->maps);
    while (c->group->shadows) retire_shadow(&c->group->shadows);
    if (bound_context == c) bind_context(f, NULL);
    else collect_context(f, c);
}
/* A game's own Java code or GLSurfaceView creates contexts that no EGL import
 * reports. EGL cannot tell who shares with whom, so each adopted group owns one
 * unused buffer name: a context that knows the name belongs to the group, and a
 * recreated context at the same address does not. ES2 and ES3 accept names that
 * glGenBuffers did not return, so the names the game receives do not change. */
#define MARKER_FIRST UINT32_C(0x7ff00000)
static pthread_mutex_t adopt_lock = PTHREAD_MUTEX_INITIALIZER; /* before owned_lock */
static uint32_t next_marker = MARKER_FIRST;
static uint32_t place_marker(void) {
    if (!bind_buffer || !is_buffer || !get_integer || next_marker == UINT32_C(0x7fffffff)) return 0;
    uint32_t name = next_marker++;
    int32_t bound = 0;
    get_integer(0x8894, &bound);
    bind_buffer(0x8892, name);
    bind_buffer(0x8892, (uint32_t)bound);
    return is_buffer(name) ? name : 0;
}
static struct gl_group *marked_group(uint32_t marker) {
    for (struct gl_context *c = contexts; c; c = c->next)
        if (marker && c->group->marker == marker) return c->group;
    return NULL;
}
/* Lock held. */
static int frontend_reports(void) {
    for (struct gl_context *c = contexts; c; c = c->next)
        if (c->token && !c->pending) return 1;
    return 0;
}
/* The context is current on this thread. GL queries stay outside owned_lock. */
static void adopt_current(struct sr_marshal_frame *f, void *display, void *native) {
    pthread_mutex_lock(&adopt_lock);
    pthread_mutex_lock(&owned_lock);
    struct gl_context *c = find_context(display, native);
    uint32_t marker = c && c->adopted ? c->group->marker : 0;
    int mark = c && c->adopted && !marker && !c->group->unmarkable;
    pthread_mutex_unlock(&owned_lock);
    if (marker && !is_buffer(marker)) {
        pthread_mutex_lock(&owned_lock);
        c = find_context(display, native);
        if (c) forget_adopted(f, c);
        c = NULL;
        pthread_mutex_unlock(&owned_lock);
    }
    if (c && !mark) { pthread_mutex_unlock(&adopt_lock); return; }
    uint32_t shared = 0;
    int unproven = 0;
    if (!c) {
        for (uint32_t last = 0;;) {
            uint32_t next = 0;
            pthread_mutex_lock(&owned_lock);
            /* A frontend that reports its contexts must report all of them. */
            if (frontend_reports()) unsupported(f);
            for (struct gl_context *peer = contexts; peer; peer = peer->next) {
                uint32_t name = peer->group->marker;
                if (!name) unproven = 1;
                else if (name > last && (!next || name < next)) next = name;
            }
            pthread_mutex_unlock(&owned_lock);
            if (f->status || !next) break;
            if (is_buffer(next)) { shared = next; break; }
            last = next;
        }
    }
    uint32_t placed = f->status || shared ? 0 : place_marker();
    pthread_mutex_lock(&owned_lock);
    if (!f->status) {
        c = find_context(display, native);
        if (!c) {
            c = add_context(f, display, native, marked_group(shared));
            if (c) c->adopted = 1;
        }
        if (c && !c->group->marker) {
            c->group->marker = placed;
            c->group->unmarkable = !placed;
            if (!placed || unproven) c->group->shadow_unsafe = 1;
        }
    }
    pthread_mutex_unlock(&owned_lock);
    pthread_mutex_unlock(&adopt_lock);
}
static int context_known(void *display, void *native) {
    pthread_mutex_lock(&owned_lock);
    int known = find_context(display, native) != NULL;
    pthread_mutex_unlock(&owned_lock);
    return known;
}
/* Once per guest call: notice an adopted context that was destroyed and
 * recreated at the same address before its old buffer records are used. */
static void check_adopted(struct sr_marshal_frame *f) {
    void *native = current_context ? current_context() : NULL;
    void *display = native && current_display ? current_display() : NULL;
    if (!display) return;
    pthread_mutex_lock(&owned_lock);
    struct gl_context *c = find_context(display, native);
    int adopted = c && c->adopted;
    pthread_mutex_unlock(&owned_lock);
    if (adopted) adopt_current(f, display, native);
}
void sr_rt_marshal_gl_context(struct sr_marshal_frame *f, unsigned event,
                               void *display, void *native, void *share) {
    if (!frame_valid(f)) return;
    if (event > SR_GL_CONTEXT_TERMINATE ||
            (event != SR_GL_CONTEXT_CURRENT && !display) ||
            ((event == SR_GL_CONTEXT_CREATE || event == SR_GL_CONTEXT_DESTROY) && !native) ||
            (event != SR_GL_CONTEXT_CREATE && share)) { unsupported(f); return; }
    if (event == SR_GL_CONTEXT_CURRENT && native && display && current_context && current_display &&
            !context_known(display, native) &&
            current_context() == native && current_display() == display)
        adopt_current(f, display, native);
    if (f->status) return;
    pthread_mutex_lock(&owned_lock);
    struct gl_context *c = native ? find_context(display, native) : NULL;
    if (event == SR_GL_CONTEXT_CREATE && native) {
        /* A new context at an adopted handle: the old one was destroyed unseen. */
        if (c && c->adopted) { forget_adopted(f, c); c = NULL; }
        struct gl_context *parent = share ? find_context(display, share) : NULL;
        if (share && !parent && !frontend_reports()) {
            parent = add_context(f, display, share, NULL);
            if (parent) parent->adopted = 1;
        }
        if (c || (share && (!parent || parent->pending))) unsupported(f);
        if (!f->status && !c) (void)add_context(f, display, native, parent ? parent->group : NULL);
    } else if (event == SR_GL_CONTEXT_CURRENT) {
        if (native && !c) unsupported(f);
        if (!f->status) bind_context(f, c);
    } else if (event == SR_GL_CONTEXT_DESTROY && c) {
        c->pending = 1; collect_context(f, c);
    } else if (event == SR_GL_CONTEXT_DESTROY) {
        unsupported(f);
    } else if (event == SR_GL_CONTEXT_TERMINATE) {
        struct gl_context *next;
        for (c = contexts; c; c = next) {
            next = c->next;
            if (c->display == display) { c->pending = 1; collect_context(f, c); }
        }
    }
    pthread_mutex_unlock(&owned_lock);
    if (!f->status && event == SR_GL_CONTEXT_CURRENT && bound_context)
        observe_context(bound_context->group);
}
uint32_t sr_rt_gl_context_event(unsigned event, void *display, void *native, void *share) {
    struct sr_marshal_frame f = {.window = sr_rt_window_base()};
    sr_rt_marshal_gl_context(&f, event, display, native, share);
    return f.status;
}
/* EGL10 exposes Java objects, not public native handles. Keep the declared
 * sharing topology even for a parent that has never been made current. Only
 * a successful frontend CURRENT may attach the actual calling-thread handles. */
static struct gl_context *find_frontend(uintptr_t display, uintptr_t token_value) {
    for (struct gl_context *c = contexts; c; c = c->next)
        if (token_value && c->token == token_value && c->display_token == display) return c;
    return NULL;
}
uint32_t sr_rt_gl_frontend_event(unsigned event, uintptr_t display, uintptr_t native,
                                 uintptr_t share) {
    struct sr_marshal_frame f = {.window = sr_rt_window_base()};
    if (event > SR_GL_CONTEXT_TERMINATE || !display ||
            ((event == SR_GL_CONTEXT_CREATE || event == SR_GL_CONTEXT_DESTROY) && !native) ||
            (event != SR_GL_CONTEXT_CREATE && share)) return SR_TRAP_IMPORT_UNIMPLEMENTED;
    void *actual = NULL, *actual_display = NULL;
    if (event == SR_GL_CONTEXT_CURRENT) {
        if (!current_context || !current_display) return SR_TRAP_IMPORT_UNIMPLEMENTED;
        actual = current_context(); actual_display = current_display();
        if (!!native != !!actual || (native && !actual_display)) return SR_TRAP_IMPORT_UNIMPLEMENTED;
    }
    pthread_mutex_lock(&owned_lock);
    struct gl_context *c = find_frontend(display, native);
    if (event == SR_GL_CONTEXT_CREATE) {
        struct gl_context *parent = share ? find_frontend(display, share) : NULL;
        if (c || (share && (!parent || parent->pending))) unsupported(&f);
        else {
            c = add_context(&f, NULL, NULL, parent ? parent->group : NULL);
            if (c) { c->display_token = display; c->token = native; }
        }
    } else if (event == SR_GL_CONTEXT_CURRENT) {
        struct gl_context *alias = actual ? find_context(actual_display, actual) : NULL;
        if (native && (!c || (c->native && (c->native != actual || c->display != actual_display)) ||
                       (alias && alias != c))) unsupported(&f);
        for (struct gl_context *peer = contexts; native && !f.status && peer; peer = peer->next)
            if (peer->display_token == display && peer->display && peer->display != actual_display)
                unsupported(&f);
        if (!f.status) {
            if (c) { c->display = actual_display; c->native = actual; }
            bind_context(&f, c);
        }
    } else if (event == SR_GL_CONTEXT_DESTROY) {
        if (!c) unsupported(&f);
        else { c->pending = 1; collect_context(&f, c); }
    } else {
        struct gl_context *next;
        for (c = contexts; c; c = next) {
            next = c->next;
            if (c->display_token == display) { c->pending = 1; collect_context(&f, c); }
        }
    }
    pthread_mutex_unlock(&owned_lock);
    if (!f.status && event == SR_GL_CONTEXT_CURRENT && bound_context)
        observe_context(bound_context->group);
    return f.status;
}
static struct gl_group *current_group(struct sr_marshal_frame *f) {
    if (!current_context || !current_display) { unsupported(f); return NULL; }
    void *context = current_context(), *display = current_display();
    if (!context || !display) { unsupported(f); return NULL; }
    sr_rt_marshal_gl_context(f, SR_GL_CONTEXT_CURRENT, display, context, NULL);
    return f->status ? NULL : bound_context->group;
}
uint32_t sr_rt_gl_external_buffer_write(uint32_t object) {
    struct sr_marshal_frame f = {.window = sr_rt_window_base()};
    check_adopted(&f);
    struct gl_group *group = current_group(&f);
    if (!group) return f.status;
    pthread_mutex_lock(&owned_lock);
    external_write(group);
    retire_shadow(find_shadow(group, object));
    struct gl_mapping **link = find_map(group, object);
    if (*link) retire_map(&f, link);
    pthread_mutex_unlock(&owned_lock);
    return f.status;
}

static int token(const unsigned char *list, const char *name) {
    if (!list) return 0;
    size_t n = strlen(name);
    const char *p = (const char *)list;
    while (*p) {
        while (*p == ' ') ++p;
        const char *end = strchr(p, ' ');
        size_t length = end ? (size_t)(end - p) : strlen(p);
        if (length == n && !memcmp(p, name, n)) return 1;
        p += length;
    }
    return 0;
}
static int major_version(void) {
    const unsigned char *v = get_string ? get_string(0x1f02) : NULL;
    return v && !strncmp((const char *)v, "OpenGL ES ", 10) &&
        v[10] >= '2' && v[10] <= '3' && v[11] == '.' ? v[10] - '0' : 0;
}
struct mapping_api { map_range_fn read; unmap_fn unmap; pointer_fn pointer; };
static struct mapping_api capabilities(struct sr_marshal_frame *f) {
    struct mapping_api api = {0};
    int major = major_version();
    if (!major || !get_proc || !get_integer || !get_parameter || !get_string ||
            !token(get_string(0x1f03), "GL_OES_mapbuffer")) {
        unsupported(f); return api;
    }
    api.pointer = get_pointer ? get_pointer : (pointer_fn)get_proc("glGetBufferPointervOES");
    if (major >= 3) {
        api.read = (map_range_fn)get_proc("glMapBufferRange");
        api.unmap = (unmap_fn)get_proc("glUnmapBuffer");
    } else if (token(get_string(0x1f03), "GL_EXT_map_buffer_range")) {
        api.read = (map_range_fn)get_proc("glMapBufferRangeEXT");
        api.unmap = unmap_buffer ? unmap_buffer : (unmap_fn)get_proc("glUnmapBufferOES");
    }
    /* OES-only ES2 can use a complete tracked upload shadow. A missing entry
     * point for an advertised readable capability is a broken contract. */
    if (major == 2 && !token(get_string(0x1f03), "GL_EXT_map_buffer_range"))
        api.unmap = unmap_buffer ? unmap_buffer : (unmap_fn)get_proc("glUnmapBufferOES");
    else if (!api.read) unsupported(f);
    if (!api.unmap || !api.pointer) unsupported(f);
    return api;
}
static int cpu_only_context(void) {
    const unsigned char *ext = get_string ? get_string(0x1f03) : NULL;
    /* ES2 core only has client-written buffers. These extensions add GPU or
     * copy writers outside this boundary. Do not reuse a CPU shadow there. */
    static const char *const writers[] = {"GL_EXT_transform_feedback", "GL_NV_transform_feedback",
        "GL_ANGLE_transform_feedback", "GL_EXT_copy_buffer", "GL_NV_copy_buffer",
        "GL_EXT_pixel_buffer_object", "GL_NV_pixel_buffer_object", "GL_EXT_buffer_storage"};
    if (!ext || major_version() != 2) return 0;
    for (unsigned i = 0; i < sizeof(writers) / sizeof(*writers); ++i)
        if (token(ext, writers[i])) return 0;
    return 1;
}
static int shadow_context(void) {
    return cpu_only_context() && token(get_string(0x1f03), "GL_OES_mapbuffer");
}
/* Restrict queried tokens to targets supported by the context. Other targets
 * fail closed, rather than guessing which future extension accepts them. */
static uint32_t binding_token(uint32_t target, int major) {
    switch (target) {
    case 0x8892: return 0x8894; /* ARRAY */
    case 0x8893: return 0x8895; /* ELEMENT_ARRAY */
    case 0x88eb: return major >= 3 ? 0x88ed : 0; /* PIXEL_PACK */
    case 0x88ec: return major >= 3 ? 0x88ef : 0; /* PIXEL_UNPACK */
    case 0x8f36: case 0x8f37: return major >= 3 ? target : 0; /* COPY */
    case 0x8c8e: return major >= 3 ? 0x8c8f : 0; /* TRANSFORM_FEEDBACK */
    case 0x8a11: return major >= 3 ? 0x8a28 : 0; /* UNIFORM */
    default: return 0;
    }
}
static uint32_t bound_object(struct sr_marshal_frame *f, uint32_t target) {
    uint32_t query = binding_token(target, major_version());
    int32_t object = 0;
    if (!query || !get_integer) { unsupported(f); return 0; }
    get_integer(query, &object); return (uint32_t)object;
}

#ifndef SR_GL_HIDDEN_EXTENSIONS
#define SR_GL_HIDDEN_EXTENSIONS ""
#endif
/* Comma-separated names from the product profile. */
static int hidden_extension(const char *name, size_t length) {
    const char *entry = SR_GL_HIDDEN_EXTENSIONS;
    while (*entry) {
        size_t size = strcspn(entry, ",");
        if (size == length && !memcmp(entry, name, length)) return 1;
        entry += size;
        if (*entry) entry++;
    }
    return 0;
}
static void hide_extensions(char *text) {
    char *out = text;
    while (*text) {
        size_t length = strcspn(text, " ");
        size_t next = length + (text[length] == ' ');
        if (!length || !hidden_extension(text, length)) {
            memmove(out, text, next);
            out += next;
        }
        text += next;
    }
    *out = 0;
}

/* An engine may apply decade-old workarounds by vendor name. A hidden name reads
 * as "unknown", so the engine takes its path for GPUs it does not recognize. */
#ifndef SR_GL_HIDDEN_VENDORS
#define SR_GL_HIDDEN_VENDORS ""
#endif
static const char *visible_vendor(const char *text) {
    const char *entry = SR_GL_HIDDEN_VENDORS;
    while (*entry) {
        size_t size = strcspn(entry, ",");
        for (const char *at = text; size && *at; ++at)
            if (!strncmp(at, entry, size)) return "unknown";
        entry += size;
        if (*entry) entry++;
    }
    return text;
}

static void publish_string(struct sr_marshal_frame *f, const char *text);
static void dispatch_string(struct sr_marshal_frame *f) {
    __typeof__(&get_string) call = sr_hle_import_target("glGetString", (void *)get_string);
    if (!call) { unsupported(f); return; }
    uint32_t name = f->core[0];
    const char *text = (const char *)call(name);
    if (!text) return; /* Keep native NULL and its error queue intact. */
    if (name == 0x1f00) text = visible_vendor(text);
    if (name != 0x1f03 || !*SR_GL_HIDDEN_EXTENSIONS) { publish_string(f, text); return; }
    char *visible = strdup(text);
    if (!visible) { fail(f, SR_TRAP_WINDOW_RANGE); return; }
    hide_extensions(visible);
    publish_string(f, visible);
    free(visible);
}

static void publish_string(struct sr_marshal_frame *f, const char *text) {
    size_t length = strnlen(text, STRING_LIMIT);
    if (length == STRING_LIMIT) { fail(f, SR_TRAP_WINDOW_RANGE); return; }
    uint32_t bytes = (uint32_t)length + 1;
    pthread_mutex_lock(&owned_lock);
    for (struct gl_string *s = strings; s; s = s->next) {
        if (s->span.bytes != bytes) continue;
        if (!sr_rt_window_readable(s->span.guest, bytes)) {
            fail(f, SR_TRAP_WINDOW_RANGE); break;
        }
        if (!memcmp(f->window + s->span.guest, text, bytes)) {
            f->result[0] = s->span.guest;
            pthread_mutex_unlock(&owned_lock); return;
        }
    }
    if (!f->status) {
        struct gl_string *s = calloc(1, sizeof(*s));
        if (!s) fail(f, SR_TRAP_WINDOW_RANGE);
        else {
            s->span = acquire_span(f, bytes);
            if (!f->status) {
                memcpy(f->window + s->span.guest, text, bytes);
                if (sr_rt_window_commit(s->span.guest,
                    s->span.guest + s->span.pages * SR_WINDOW_GRANULE, SR_PROT_READ))
                    fail(f, SR_TRAP_WINDOW_RANGE);
            }
            if (f->status) { release_span(f, s->span); free(s); }
            else { s->next = strings; strings = s; f->result[0] = s->span.guest; }
        }
    }
    pthread_mutex_unlock(&owned_lock);
}

static void dispatch_map(struct sr_marshal_frame *f) {
    __typeof__(&map_buffer) call = sr_hle_import_target("glMapBufferOES", (void *)map_buffer);
    struct mapping_api api = capabilities(f);
    if (f->status || !call) { unsupported(f); return; }
    struct gl_group *group = current_group(f);
    if (!group) return;
    void *native_context = current_context();
    uint32_t target = f->core[0], object = bound_object(f, target);
    if (f->status) return;
    int32_t size = 0, mapped = 0;
    if (object) {
        get_parameter(target, 0x8764, &size); /* BUFFER_SIZE */
        get_parameter(target, 0x88bc, &mapped);
    }
    if (!object || mapped || size == 0 || f->core[1] != 0x88b9) {
        /* Native invalid input retains its original GL error semantics. */
        void *unexpected = call(target, f->core[1]);
        if (unexpected) { api.unmap(target); unsupported(f); }
        return;
    }
    if (size < 0) { unsupported(f); return; }
    struct gl_mapping *m = calloc(1, sizeof(*m));
    if (!m) { fail(f, SR_TRAP_WINDOW_RANGE); return; }
    pthread_mutex_lock(&owned_lock);
    uint64_t epoch = group->external_writes;
    m->span = acquire_span(f, (uint32_t)size);
    pthread_mutex_unlock(&owned_lock);
    if (f->status) { free(m); return; }
    /* Read only through a mapping whose READ bit explicitly permits it.
     * Then establish the requested OES write-only mapping, including native
     * BUFFER_ACCESS state, via the importing DSO's live function slot. */
    void *discard_pointer, *snapshot = NULL;
    if (api.read) {
        snapshot = api.read(target, 0, size, 1); /* MAP_READ_BIT */
        if (!snapshot) { unsupported(f); goto discard; }
        if (current_group(f) != group || f->status || bound_object(f, target) != object) {
            unsupported(f); goto discard;
        }
        if (!sr_rt_window_writable(m->span.guest, m->span.bytes)) {
            fail(f, SR_TRAP_WINDOW_RANGE); (void)api.unmap(target); goto discard;
        }
        memcpy(f->window + m->span.guest, snapshot, m->span.bytes);
        unsigned char snapshot_ok = api.unmap(target);
        snapshot = NULL;
        if (!snapshot_ok) {
            if (current_group(f) == group && !f->status) {
                pthread_mutex_lock(&owned_lock); retire_shadow(find_shadow(group, object));
                pthread_mutex_unlock(&owned_lock);
            }
            unsupported(f); goto discard;
        }
    } else {
        int safe_shadow = shadow_context();
        pthread_mutex_lock(&owned_lock);
        struct gl_shadow *s = *find_shadow(group, object);
        if (!safe_shadow || group->shadow_unsafe || !s || s->bytes != (uint32_t)size) unsupported(f);
        else if (!sr_rt_window_writable(m->span.guest, m->span.bytes)) fail(f, SR_TRAP_WINDOW_RANGE);
        else memcpy(f->window + m->span.guest, s->data, s->bytes);
        pthread_mutex_unlock(&owned_lock);
        if (f->status) goto discard;
    }
    if (bound_object(f, target) != object || f->status) { unsupported(f); goto discard; }
    m->host = call(target, f->core[1]);
    if (!m->host) goto discard;
    void *pointer = NULL;
    api.pointer(target, 0x88bd, &pointer);
    if (pointer != m->host || current_group(f) != group || f->status ||
            bound_object(f, target) != object) {
        unsupported(f); goto discard; /* never copy into an unproven native pointer */
    }
    m->object = object;
    pthread_mutex_lock(&owned_lock);
    if (epoch != group->external_writes) unsupported(f);
    struct gl_mapping **link = find_map(group, object);
    if (!f->status && *link) retire_map(f, link);
    if (!f->status) { m->next = group->maps; group->maps = m; f->result[0] = m->span.guest; }
    pthread_mutex_unlock(&owned_lock);
    if (!f->status) return;
 discard:
    discard_pointer = m->host ? m->host : snapshot;
    if (discard_pointer && current_context() == native_context) {
        int32_t now = 0;
        get_integer(binding_token(target, major_version()), &now);
        if ((uint32_t)now == object) {
            void *pointer_now = NULL;
            api.pointer(target, 0x88bd, &pointer_now);
            if (pointer_now == discard_pointer) (void)api.unmap(target);
        }
    }
    pthread_mutex_lock(&owned_lock); release_span(f, m->span); pthread_mutex_unlock(&owned_lock);
    free(m);
}

static void dispatch_unmap(struct sr_marshal_frame *f) {
    __typeof__(&unmap_buffer) call = sr_hle_import_target("glUnmapBufferOES", (void *)unmap_buffer);
    struct mapping_api api = capabilities(f);
    if (f->status || !call) { unsupported(f); return; }
    struct gl_group *group = current_group(f);
    if (!group) return;
    uint32_t target = f->core[0], object = bound_object(f, target);
    if (f->status) return;
    void *pointer = NULL;
    if (object) api.pointer(target, 0x88bd, &pointer);
    int32_t size = 0;
    if (pointer) get_parameter(target, 0x8764, &size);
    if (current_group(f) != group || f->status || bound_object(f, target) != object) {
        unsupported(f); return;
    }
    pthread_mutex_lock(&owned_lock);
    struct gl_mapping **link = find_map(group, object);
    if (pointer) {
        if (!*link || (*link)->host != pointer || size < 0 ||
                (uint32_t)size != (*link)->span.bytes) unsupported(f);
        else if (!sr_rt_window_readable((*link)->span.guest, (*link)->span.bytes))
            fail(f, SR_TRAP_WINDOW_RANGE);
        else {
            memcpy(pointer, f->window + (*link)->span.guest, (*link)->span.bytes);
            struct gl_shadow *s = *find_shadow(group, object);
            if (s && s->bytes == (*link)->span.bytes)
                memcpy(s->data, f->window + (*link)->span.guest, s->bytes);
        }
    }
    pthread_mutex_unlock(&owned_lock);
    if (f->status) return;
    f->result[0] = call(target);
    if (current_group(f) != group || f->status || bound_object(f, target) != object) {
        unsupported(f); return;
    }
    pthread_mutex_lock(&owned_lock);
    link = find_map(group, object);
    if (*link) retire_map(f, link); /* GL_FALSE also invalidates the pointer. */
    if (!f->result[0]) retire_shadow(find_shadow(group, object));
    pthread_mutex_unlock(&owned_lock);
}

static void dispatch_pointer(struct sr_marshal_frame *f) {
    __typeof__(&get_pointer) call = sr_hle_import_target("glGetBufferPointervOES", (void *)get_pointer);
    (void)capabilities(f);
    if (f->status || !call) { unsupported(f); return; }
    if (!f->core[2] || !sr_rt_window_writable(f->core[2], 4)) {
        fail(f, SR_TRAP_WINDOW_RANGE); return;
    }
    struct gl_group *group = current_group(f);
    if (!group) return;
    uint32_t object = bound_object(f, f->core[0]);
    if (f->status) return;
    if (f->core[1] != 0x88bd || !object) {
        /* No output is defined on these native errors. */
        void *unused = NULL; call(f->core[0], f->core[1], &unused); return;
    }
    void *pointer = NULL; call(f->core[0], f->core[1], &pointer);
    if (current_group(f) != group || f->status || bound_object(f, f->core[0]) != object) {
        unsupported(f); return;
    }
    uint32_t guest = 0;
    pthread_mutex_lock(&owned_lock);
    struct gl_mapping *m = *find_map(group, object);
    if (pointer && (!m || m->host != pointer)) unsupported(f);
    else if (pointer) {
        if (!sr_rt_window_readable(m->span.guest, m->span.bytes)) fail(f, SR_TRAP_WINDOW_RANGE);
        else guest = m->span.guest;
    }
    if (!f->status && !sr_rt_window_writable(f->core[2], 4)) fail(f, SR_TRAP_WINDOW_RANGE);
    if (!f->status) memcpy(f->window + f->core[2], &guest, 4);
    pthread_mutex_unlock(&owned_lock);
}

static void dispatch_data(struct sr_marshal_frame *f, int track) {
    buffer_data_fn call = (buffer_data_fn)upload_target("glBufferData");
    if (!call || !get_parameter || !get_integer || !get_string || !current_context || !current_context()) {
        unsupported(f); return;
    }
    struct gl_group *group = current_group(f);
    if (!group) return;
    uint32_t object = bound_object(f, f->core[0]);
    if (f->status) return;
    int32_t size = (int32_t)f->core[1];
    uint32_t guest = f->core[2];
    if (guest && size > 0 && !sr_rt_window_readable(guest, (uint32_t)size)) {
        fail(f, SR_TRAP_WINDOW_RANGE); return;
    }
    int32_t old_size = 0, old_mapped = 0;
    if (object) {
        get_parameter(f->core[0], 0x8764, &old_size);
        if (token(get_string(0x1f03), "GL_OES_mapbuffer") || major_version() >= 3)
            get_parameter(f->core[0], 0x88bc, &old_mapped);
    }
    /* Invalid inputs go through the original import edge, without creating a
     * shadow. NULL allocations have unspecified contents: choose zeroes and
     * supply those same bytes to GL, so later partial writes preserve them. */
    uint32_t usage = f->core[3];
    int valid = object && size >= 0 && (usage == 0x88e0 || usage == 0x88e4 || usage == 0x88e8);
    int can_track = track && valid && shadow_context() && !group->shadow_unsafe;
    struct gl_shadow *candidate = NULL;
    if (can_track && size) {
        candidate = new_shadow(f, object, (uint32_t)size, guest ? f->window + guest : NULL);
        if (f->status) return;
    }
    pthread_mutex_lock(&owned_lock); uint64_t epoch = group->external_writes; pthread_mutex_unlock(&owned_lock);
    call(f->core[0], size, candidate ? candidate->data :
         guest && size > 0 ? f->window + guest : NULL, usage);
    if (current_group(f) != group || f->status || bound_object(f, f->core[0]) != object) {
        unsupported(f); goto discard_shadow;
    }
    if (!object) goto discard_shadow;
    int32_t now_size = 0;
    get_parameter(f->core[0], 0x8764, &now_size);
    pthread_mutex_lock(&owned_lock);
    int tracked = *find_map(group, object) != NULL;
    pthread_mutex_unlock(&owned_lock);
    int32_t mapped = 0;
    if (tracked || can_track) get_parameter(f->core[0], 0x88bc, &mapped);
    if (current_group(f) != group || f->status || bound_object(f, f->core[0]) != object) {
        unsupported(f); goto discard_shadow;
    }
    if (!mapped) {
        pthread_mutex_lock(&owned_lock);
        struct gl_mapping **link = find_map(group, object);
        if (*link) retire_map(f, link);
        struct gl_shadow **shadow = find_shadow(group, object);
        if (!track && valid) external_write(group);
        if (epoch != group->external_writes) retire_shadow(shadow);
        else if (can_track && !group->shadow_unsafe && now_size == size && valid) {
            retire_shadow(shadow);
            if (candidate) { candidate->next = group->shadows; group->shadows = candidate; candidate = NULL; }
        } else if ((!track && valid) || now_size != old_size || (old_mapped && !mapped)) {
            retire_shadow(shadow);
        }
        pthread_mutex_unlock(&owned_lock);
    }
 discard_shadow:
    if (candidate) { pthread_mutex_lock(&owned_lock); retire_shadow(&candidate); pthread_mutex_unlock(&owned_lock); }
}
static void dispatch_sub_data(struct sr_marshal_frame *f) {
    buffer_sub_data_fn call = (buffer_sub_data_fn)upload_target("glBufferSubData");
    if (!call || !get_parameter || !get_integer || !get_string) { unsupported(f); return; }
    struct gl_group *group = current_group(f);
    if (!group) return;
    uint32_t target = f->core[0], object = bound_object(f, target), guest = f->core[3];
    if (f->status) return;
    int32_t offset = (int32_t)f->core[1], bytes = (int32_t)f->core[2], size = 0, mapped = 0;
    if (object) {
        get_parameter(target, 0x8764, &size);
        if (token(get_string(0x1f03), "GL_OES_mapbuffer") || major_version() >= 3)
            get_parameter(target, 0x88bc, &mapped);
    }
    if (bytes > 0 && (!guest || !sr_rt_window_readable(guest, (uint32_t)bytes))) {
        fail(f, SR_TRAP_WINDOW_RANGE); return;
    }
    /* Snapshot before calling hooks: an input may alias a live guest lease. */
    unsigned char *copy = NULL;
    int valid = object && size >= 0 && offset >= 0 && bytes >= 0 &&
                (uint64_t)(uint32_t)offset + (uint32_t)bytes <= (uint32_t)size && !mapped;
    struct gl_shadow *candidate = NULL;
    int independent_copy = 0;
    if (valid && bytes > 0 && guest) {
        if ((uint32_t)bytes > SHADOW_LIMIT) { fail(f, SR_TRAP_WINDOW_RANGE); return; }
        if (offset == 0 && bytes == size && shadow_context() && !group->shadow_unsafe) {
            candidate = new_shadow(f, object, (uint32_t)bytes, f->window + guest);
            if (f->status) return;
            copy = candidate->data;
        } else {
            copy = malloc((size_t)bytes);
            if (!copy) { fail(f, SR_TRAP_WINDOW_RANGE); return; }
            memcpy(copy, f->window + guest, (size_t)bytes); independent_copy = 1;
        }
    }
    pthread_mutex_lock(&owned_lock); uint64_t epoch = group->external_writes; pthread_mutex_unlock(&owned_lock);
    call(target, offset, bytes, copy ? copy : guest && bytes > 0 ? f->window + guest : NULL);
    if (current_group(f) != group || f->status || bound_object(f, target) != object) unsupported(f);
    if (!f->status && valid && bytes > 0) {
        int safe_shadow = shadow_context();
        pthread_mutex_lock(&owned_lock);
        struct gl_shadow **link = find_shadow(group, object), *s = *link;
        if (epoch != group->external_writes || !copy || !safe_shadow || group->shadow_unsafe ||
                (s && s->bytes != (uint32_t)size)) retire_shadow(link);
        else if (candidate) {
            retire_shadow(link);
            candidate->next = group->shadows; group->shadows = candidate; candidate = NULL;
        } else if (s) memcpy(s->data + offset, copy, (size_t)bytes);
        pthread_mutex_unlock(&owned_lock);
    }
    if (independent_copy) free(copy);
    if (candidate) { pthread_mutex_lock(&owned_lock); retire_shadow(&candidate); pthread_mutex_unlock(&owned_lock); }
}
static void dispatch_delete(struct sr_marshal_frame *f) {
    __typeof__(&delete_buffers) call = sr_hle_import_target("glDeleteBuffers", (void *)delete_buffers);
    if (!call || !is_buffer) { unsupported(f); return; }
    struct gl_group *group = current_group(f);
    if (!group) return;
    int32_t count = (int32_t)f->core[0];
    uint32_t guest = f->core[1];
    if (count <= 0) { call(count, NULL); return; }
    uint64_t bytes = (uint64_t)(uint32_t)count * 4;
    if (!guest || bytes > UINT32_MAX || !sr_rt_window_readable(guest, (uint32_t)bytes)) {
        fail(f, SR_TRAP_WINDOW_RANGE); return;
    }
    /* Independent host array: native hooks must not receive unaligned uint32_t
     * accesses or be able to mutate the list before its retirement pass. */
    uint32_t *objects = malloc((size_t)bytes);
    if (!objects) { fail(f, SR_TRAP_WINDOW_RANGE); return; }
    memcpy(objects, f->window + guest, (size_t)bytes);
    call(count, objects);
    if (current_group(f) != group || f->status) { unsupported(f); free(objects); return; }
    for (int32_t i = 0; i < count; ++i) {
        int exists = is_buffer(objects[i]);
        if (current_group(f) != group || f->status) { unsupported(f); break; }
        if (exists) continue;
        pthread_mutex_lock(&owned_lock);
        struct gl_mapping **link = find_map(group, objects[i]);
        if (*link) retire_map(f, link);
        retire_shadow(find_shadow(group, objects[i]));
        pthread_mutex_unlock(&owned_lock);
    }
    free(objects);
}
void sr_marshal_gl_dispatch(struct sr_marshal_frame *f, uint32_t operation) {
    if (!frame_valid(f)) return;
    f->result[0] = f->result[1] = 0;
    if (operation != SR_MARSHAL_OP_GL_GET_STRING) check_adopted(f);
    if (f->status) return;
    switch (operation) {
    case SR_MARSHAL_OP_GL_GET_STRING: dispatch_string(f); return;
    case SR_MARSHAL_OP_GL_MAP_BUFFER_OES: dispatch_map(f); return;
    case SR_MARSHAL_OP_GL_UNMAP_BUFFER_OES: dispatch_unmap(f); return;
    case SR_MARSHAL_OP_GL_GET_BUFFER_POINTER_OES: dispatch_pointer(f); return;
    case SR_MARSHAL_OP_GL_BUFFER_DATA: dispatch_data(f, 0); return;
    case SR_MARSHAL_OP_GL_BUFFER_DATA_TRACKED: dispatch_data(f, 1); return;
    case SR_MARSHAL_OP_GL_BUFFER_SUB_DATA: dispatch_sub_data(f); return;
    case SR_MARSHAL_OP_GL_DELETE_BUFFERS: dispatch_delete(f); return;
    default: unsupported(f); return;
    }
}
