/* Arenas: every result is one arena, freed whole by redu_free. */
#include "internal.h"

#include <stdalign.h>

typedef struct blk {
    struct blk *next;
    size_t used, cap;
    alignas(max_align_t) unsigned char data[];
} blk;

struct redu__arena {
    blk *head;
};

#define RESULT_MAGIC 0x72656475u /* "redu" */

typedef struct hdr {
    uint32_t magic;
    redu__arena *arena;
} hdr;

#define HDR_SIZE ((sizeof(hdr) + alignof(max_align_t) - 1) / alignof(max_align_t) * alignof(max_align_t))

static void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) {
        fputs("redu-sandbox-sdk: out of memory\n", stderr);
        abort();
    }
    return p;
}

redu__arena *redu__arena_new(void) {
    redu__arena *a = xmalloc(sizeof *a);
    a->head = NULL;
    return a;
}

void redu__arena_free(redu__arena *a) {
    if (!a) return;
    blk *b = a->head;
    while (b) {
        blk *n = b->next;
        free(b);
        b = n;
    }
    free(a);
}

void *redu__alloc(redu__arena *a, size_t size) {
    size_t al = alignof(max_align_t);
    size = (size + al - 1) / al * al;
    if (size == 0) size = al;
    blk *b = a->head;
    if (!b || b->cap - b->used < size) {
        size_t cap = size > 8192 ? size : 8192;
        if (b && b->cap * 2 > cap && b->cap < (1u << 20)) cap = b->cap * 2 > size ? b->cap * 2 : size;
        blk *nb = xmalloc(sizeof(blk) + cap);
        nb->used = 0;
        nb->cap = cap;
        nb->next = b;
        a->head = nb;
        b = nb;
    }
    void *p = b->data + b->used;
    b->used += size;
    memset(p, 0, size);
    return p;
}

char *redu__strndup(redu__arena *a, const char *s, size_t n) {
    if (!s) return NULL;
    char *p = redu__alloc(a, n + 1);
    memcpy(p, s, n);
    p[n] = 0;
    return p;
}

char *redu__strdup(redu__arena *a, const char *s) {
    return s ? redu__strndup(a, s, strlen(s)) : NULL;
}

char *redu__sprintf(redu__arena *a, const char *fmt, ...) {
    va_list ap, aq;
    va_start(ap, fmt);
    va_copy(aq, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    char *p = redu__alloc(a, (size_t)(n < 0 ? 0 : n) + 1);
    if (n > 0) vsnprintf(p, (size_t)n + 1, fmt, aq);
    va_end(aq);
    return p;
}

void *redu__result_new(size_t size, redu__arena **arena) {
    redu__arena *a = redu__arena_new();
    unsigned char *p = redu__alloc(a, HDR_SIZE + size);
    hdr *h = (hdr *)p;
    h->magic = RESULT_MAGIC;
    h->arena = a;
    if (arena) *arena = a;
    return p + HDR_SIZE;
}

void *redu__result_in(redu__arena *a, size_t size) {
    unsigned char *p = redu__alloc(a, HDR_SIZE + size);
    hdr *h = (hdr *)p;
    h->magic = RESULT_MAGIC;
    h->arena = a;
    return p + HDR_SIZE;
}

redu__arena *redu__result_arena(const void *result) {
    if (!result) return NULL;
    const hdr *h = (const hdr *)((const unsigned char *)result - HDR_SIZE);
    return h->magic == RESULT_MAGIC ? h->arena : NULL;
}

void redu_free(void *result) {
    if (!result) return;
    hdr *h = (hdr *)((unsigned char *)result - HDR_SIZE);
    if (h->magic != RESULT_MAGIC) {
        fputs("redu-sandbox-sdk: redu_free given a pointer this SDK did not hand back\n", stderr);
        abort();
    }
    h->magic = 0;
    redu__arena_free(h->arena);
}
