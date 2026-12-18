/* Files in a sandbox: whole reads, ranges, large files, and writes. */
#include "internal.h"

static redu_error *file_path(const char *path) {
    if (!path || path[0] != '/') return redu__invalid("path must be an absolute path, starting with /.");
    if (strlen(path) > 4096) return redu__invalid("path must be at most 4096 characters.");
    return NULL;
}

static char *route_of(const char *id, const char *path) {
    redu__buf b;
    redu__buf_init(&b);
    redu__buf_puts(&b, "/v1/sandboxes/");
    redu__buf_encode(&b, id);
    redu__buf_puts(&b, "/files?path=");
    redu__buf_encode(&b, path);
    return redu__buf_take(&b);
}

static redu_error *unknown_status(int status, const char *route) {
    redu_error *e = redu__errorf(status, "unexpected_answer",
                                 "redu answered HTTP %d to the file's read, which this client does not recognise.",
                                 status);
    redu__error_set_where(e, "GET", route);
    return e;
}

redu_error *redu_sandboxes_read_file(redu_client *c, const char *id, const char *path, redu_bytes **out) {
    *out = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (!e) e = file_path(path);
    if (e) return e;
    char *route = route_of(id, path);
    redu__req req;
    memset(&req, 0, sizeof req);
    req.raw = 1;
    redu__resp *r;
    e = redu__request(c, "GET", route, &req, &r);
    if (!e && r->status != 200 && r->status != 206) {
        e = unknown_status(r->status, route);
        redu__resp_free(r);
    }
    free(route);
    if (e) return e;
    redu_bytes *b = redu__result_in(r->arena, sizeof *b);
    b->data = (const uint8_t *)r->body;
    b->len = r->len;
    redu__resp_release(r);
    *out = b;
    return NULL;
}

/* Content-Range: bytes <first>-<last>/<size or *> */
static int content_range(const char *v, int64_t *first, int64_t *last, int *has_size, int64_t *size) {
    if (!v) return 0;
    while (*v == ' ') v++;
    if (strncasecmp(v, "bytes", 5) != 0) return 0;
    v += 5;
    while (*v == ' ') v++;
    char *end;
    long long f = strtoll(v, &end, 10);
    if (end == v || *end != '-') return 0;
    v = end + 1;
    long long l = strtoll(v, &end, 10);
    if (end == v || *end != '/') return 0;
    v = end + 1;
    *first = f;
    *last = l;
    if (*v == '*') {
        *has_size = 0;
        return 1;
    }
    long long s = strtoll(v, &end, 10);
    if (end == v) return 0;
    *has_size = 1;
    *size = s;
    return 1;
}

redu_error *redu_sandboxes_read_file_range(redu_client *c, const char *id, const char *path, int64_t offset,
                                           int64_t length, redu_file_range **out) {
    *out = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (!e) e = file_path(path);
    if (!e && offset < 0) e = redu__invalid("offset must be a whole number of 0 or more.");
    if (e) return e;
    char *route = route_of(id, path);
    char range[64];
    if (length > 0) snprintf(range, sizeof range, "bytes=%lld-%lld", (long long)offset, (long long)(offset + length - 1));
    else snprintf(range, sizeof range, "bytes=%lld-", (long long)offset);
    redu__req req;
    memset(&req, 0, sizeof req);
    req.raw = 1;
    req.range = range;
    redu__resp *r;
    e = redu__request(c, "GET", route, &req, &r);
    if (!e && r->status != 200 && r->status != 206) {
        e = unknown_status(r->status, route);
        redu__resp_free(r);
    }
    free(route);
    if (e) return e;
    redu_file_range *fr = redu__result_in(r->arena, sizeof *fr);
    fr->data = (const uint8_t *)r->body;
    fr->len = r->len;
    if (r->status == 200) {
        fr->offset = 0;
        fr->next = (int64_t)r->len;
        fr->has_size = 1;
        fr->size = (int64_t)r->len;
    } else {
        int64_t first = offset, last = 0, size = 0;
        int has_size = 0;
        if (!content_range(r->content_range, &first, &last, &has_size, &size)) {
            first = offset;
            has_size = 0;
        }
        fr->offset = first;
        fr->next = first + (int64_t)r->len;
        fr->has_size = has_size;
        fr->size = size;
    }
    redu__resp_release(r);
    *out = fr;
    return NULL;
}

struct redu_file_ranges {
    redu_client *c;
    char *id, *path;
    int64_t offset, chunk;
    int done;
};

redu_error *redu_sandboxes_read_file_ranges(redu_client *c, const char *id, const char *path,
                                            const redu_file_read_options *o, redu_file_ranges **out) {
    *out = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (!e) e = file_path(path);
    if (!e && o && o->offset.set && o->offset.value < 0) e = redu__invalid("offset must be a whole number of 0 or more.");
    if (!e && o && o->chunk_bytes.set && o->chunk_bytes.value < 1)
        e = redu__invalid("chunk_bytes must be a whole number of 1 or more.");
    if (e) return e;
    redu_file_ranges *fr = calloc(1, sizeof *fr);
    if (!fr) abort();
    fr->c = c;
    fr->id = strdup(id);
    fr->path = strdup(path);
    fr->offset = o && o->offset.set ? o->offset.value : 0;
    fr->chunk = o && o->chunk_bytes.set ? o->chunk_bytes.value : REDU_FILE_READ_MAX_BYTES;
    if (fr->chunk > REDU_FILE_READ_MAX_BYTES) fr->chunk = REDU_FILE_READ_MAX_BYTES;
    *out = fr;
    return NULL;
}

redu_error *redu_file_ranges_next(redu_file_ranges *fr, redu_file_range **out) {
    *out = NULL;
    if (fr->done) return NULL;
    redu_file_range *part;
    redu_error *e = redu_sandboxes_read_file_range(fr->c, fr->id, fr->path, fr->offset, fr->chunk, &part);
    if (e) {
        /* the range starts at or after the end of the file: it has been read to its end */
        if (e->status == 416) {
            redu_free(e);
            fr->done = 1;
            return NULL;
        }
        return e;
    }
    if (part->len == 0) {
        redu_free(part);
        fr->done = 1;
        return NULL;
    }
    if (part->next <= fr->offset) fr->done = 1;
    fr->offset = part->next;
    if (part->has_size && fr->offset >= part->size) fr->done = 1;
    *out = part;
    return NULL;
}

void redu_file_ranges_free(redu_file_ranges *fr) {
    if (!fr) return;
    free(fr->id);
    free(fr->path);
    free(fr);
}

redu_error *redu_sandboxes_read_large_file(redu_client *c, const char *id, const char *path,
                                           const redu_file_read_options *o, redu_bytes **out) {
    *out = NULL;
    redu_file_ranges *fr;
    redu_error *e = redu_sandboxes_read_file_ranges(c, id, path, o, &fr);
    if (e) return e;
    redu__buf all;
    redu__buf_init(&all);
    for (;;) {
        redu_file_range *part;
        e = redu_file_ranges_next(fr, &part);
        if (e || !part) break;
        redu__buf_put(&all, part->data, part->len);
        redu_free(part);
    }
    redu_file_ranges_free(fr);
    if (e) {
        redu__buf_free(&all);
        return e;
    }
    redu__arena *a;
    redu_bytes *b = redu__result_new(sizeof *b, &a);
    b->data = (const uint8_t *)redu__strndup(a, all.data ? all.data : "", all.len);
    b->len = all.len;
    redu__buf_free(&all);
    *out = b;
    return NULL;
}

redu_error *redu_sandboxes_write_file(redu_client *c, const char *id, const char *path, const void *data, size_t len,
                                      const redu_write_file_options *o, redu_written_file **out) {
    *out = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (!e) e = file_path(path);
    if (!e && !data && len) e = redu__invalid("data must not be NULL.");
    if (!e && len > REDU_FILE_WRITE_MAX_BYTES)
        e = redu__invalid("A file written to a sandbox is at most %d bytes; this one is %zu.", REDU_FILE_WRITE_MAX_BYTES,
                          len);
    if (!e && o && o->mode) {
        size_t n = strlen(o->mode);
        int ok = n == 3 || n == 4;
        for (size_t i = 0; ok && i < n; i++) ok = o->mode[i] >= '0' && o->mode[i] <= '7';
        if (!ok) e = redu__invalid("mode must be 3 or 4 octal digits, such as \"644\" or \"0755\".");
    }
    if (e) return e;
    char *route0 = route_of(id, path);
    redu__buf route;
    redu__buf_init(&route);
    redu__buf_puts(&route, route0);
    free(route0);
    if (o && o->mode) redu__buf_printf(&route, "&mode=%s", o->mode);
    redu__req req;
    memset(&req, 0, sizeof req);
    req.raw_body = data ? data : "";
    req.raw_len = len;
    req.has_raw_body = 1;
    redu__resp *r;
    e = redu__request(c, "PUT", route.data, &req, &r);
    if (!e && !(r->status == 200 && redu__json_is_num(redu_json_get(r->json, "bytes")))) {
        e = redu__unexpected(r, "PUT", route.data, "the file's write");
        redu__resp_free(r);
    }
    redu__buf_free(&route);
    if (e) return e;
    redu_written_file *w = redu__result_in(r->arena, sizeof *w);
    w->path = redu__get_str(r->arena, r->json, "path");
    redu__get_int(r->json, "bytes", &w->bytes);
    w->json = r->json;
    redu__resp_release(r);
    *out = w;
    return NULL;
}
