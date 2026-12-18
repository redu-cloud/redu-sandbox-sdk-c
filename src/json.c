/* JSON: a reader into an arena, the public read functions, and a writer. */
#include "internal.h"

#include <errno.h>
#include <math.h>

/* ---- reader ------------------------------------------------------------------------------------------------------ */

typedef struct parser {
    redu__arena *a;
    const char *p, *end;
    int depth;
} parser;

#define MAX_DEPTH 512

static void ws(parser *ps) {
    while (ps->p < ps->end && (*ps->p == ' ' || *ps->p == '\t' || *ps->p == '\n' || *ps->p == '\r')) ps->p++;
}

static redu_json *node(parser *ps, redu_json_type t) {
    redu_json *v = redu__alloc(ps->a, sizeof *v);
    v->type = t;
    return v;
}

static int hex4(const char *s, unsigned *out) {
    unsigned v = 0;
    for (int i = 0; i < 4; i++) {
        char c = s[i];
        v <<= 4;
        if (c >= '0' && c <= '9') v |= (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') v |= (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v |= (unsigned)(c - 'A' + 10);
        else return 0;
    }
    *out = v;
    return 1;
}

static size_t utf8(unsigned cp, char *o) {
    if (cp < 0x80) { o[0] = (char)cp; return 1; }
    if (cp < 0x800) { o[0] = (char)(0xC0 | (cp >> 6)); o[1] = (char)(0x80 | (cp & 0x3F)); return 2; }
    if (cp < 0x10000) {
        o[0] = (char)(0xE0 | (cp >> 12)); o[1] = (char)(0x80 | ((cp >> 6) & 0x3F)); o[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    o[0] = (char)(0xF0 | (cp >> 18)); o[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    o[2] = (char)(0x80 | ((cp >> 6) & 0x3F)); o[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

/* A string starting at the opening quote; text and length into *s, *n. */
static int str(parser *ps, const char **s, size_t *n) {
    ps->p++; /* the quote */
    const char *start = ps->p;
    int plain = 1;
    while (ps->p < ps->end && *ps->p != '"') {
        if (*ps->p == '\\') { plain = 0; ps->p += 2; continue; }
        if ((unsigned char)*ps->p < 0x20) return 0;
        ps->p++;
    }
    if (ps->p >= ps->end) return 0;
    size_t raw = (size_t)(ps->p - start);
    ps->p++; /* closing quote */
    if (plain) {
        *s = redu__strndup(ps->a, start, raw);
        *n = raw;
        return 1;
    }
    char *o = redu__alloc(ps->a, raw + 1);
    size_t k = 0;
    for (const char *q = start; q < start + raw; q++) {
        if (*q != '\\') { o[k++] = *q; continue; }
        q++;
        switch (*q) {
        case '"': o[k++] = '"'; break;
        case '\\': o[k++] = '\\'; break;
        case '/': o[k++] = '/'; break;
        case 'b': o[k++] = '\b'; break;
        case 'f': o[k++] = '\f'; break;
        case 'n': o[k++] = '\n'; break;
        case 'r': o[k++] = '\r'; break;
        case 't': o[k++] = '\t'; break;
        case 'u': {
            unsigned cp;
            if (q + 4 >= start + raw + 1 || !hex4(q + 1, &cp)) return 0;
            q += 4;
            if (cp >= 0xD800 && cp <= 0xDBFF && q + 6 < start + raw + 1 && q[1] == '\\' && q[2] == 'u') {
                unsigned lo;
                if (hex4(q + 3, &lo) && lo >= 0xDC00 && lo <= 0xDFFF) {
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    q += 6;
                }
            }
            if (cp >= 0xD800 && cp <= 0xDFFF) cp = 0xFFFD; /* a lone surrogate */
            k += utf8(cp, o + k);
            break;
        }
        default:
            return 0;
        }
    }
    o[k] = 0;
    *s = o;
    *n = k;
    return 1;
}

static redu_json *value(parser *ps);

static redu_json *array(parser *ps) {
    ps->p++;
    redu_json *v = node(ps, REDU_JSON_ARRAY);
    size_t cap = 0;
    ws(ps);
    if (ps->p < ps->end && *ps->p == ']') { ps->p++; return v; }
    for (;;) {
        redu_json *it = value(ps);
        if (!it) return NULL;
        if (v->n == cap) {
            size_t nc = cap ? cap * 2 : 8;
            redu_json **ni = redu__alloc(ps->a, nc * sizeof *ni);
            if (cap) memcpy(ni, v->items, cap * sizeof *ni);
            v->items = ni;
            cap = nc;
        }
        v->items[v->n++] = it;
        ws(ps);
        if (ps->p < ps->end && *ps->p == ',') { ps->p++; continue; }
        if (ps->p < ps->end && *ps->p == ']') { ps->p++; return v; }
        return NULL;
    }
}

static redu_json *object(parser *ps) {
    ps->p++;
    redu_json *v = node(ps, REDU_JSON_OBJECT);
    size_t cap = 0;
    ws(ps);
    if (ps->p < ps->end && *ps->p == '}') { ps->p++; return v; }
    for (;;) {
        ws(ps);
        if (ps->p >= ps->end || *ps->p != '"') return NULL;
        const char *k;
        size_t kn;
        if (!str(ps, &k, &kn)) return NULL;
        ws(ps);
        if (ps->p >= ps->end || *ps->p != ':') return NULL;
        ps->p++;
        redu_json *it = value(ps);
        if (!it) return NULL;
        if (v->n == cap) {
            size_t nc = cap ? cap * 2 : 8;
            redu_json **ni = redu__alloc(ps->a, nc * sizeof *ni);
            const char **nk = redu__alloc(ps->a, nc * sizeof *nk);
            if (cap) {
                memcpy(ni, v->items, cap * sizeof *ni);
                memcpy(nk, v->keys, cap * sizeof *nk);
            }
            v->items = ni;
            v->keys = nk;
            cap = nc;
        }
        v->keys[v->n] = k;
        v->items[v->n++] = it;
        ws(ps);
        if (ps->p < ps->end && *ps->p == ',') { ps->p++; continue; }
        if (ps->p < ps->end && *ps->p == '}') { ps->p++; return v; }
        return NULL;
    }
}

static redu_json *number(parser *ps) {
    const char *s = ps->p;
    if (ps->p < ps->end && *ps->p == '-') ps->p++;
    if (ps->p >= ps->end) return NULL;
    if (*ps->p == '0') ps->p++;
    else if (*ps->p >= '1' && *ps->p <= '9') while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9') ps->p++;
    else return NULL;
    if (ps->p < ps->end && *ps->p == '.') {
        ps->p++;
        if (ps->p >= ps->end || *ps->p < '0' || *ps->p > '9') return NULL;
        while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9') ps->p++;
    }
    if (ps->p < ps->end && (*ps->p == 'e' || *ps->p == 'E')) {
        ps->p++;
        if (ps->p < ps->end && (*ps->p == '+' || *ps->p == '-')) ps->p++;
        if (ps->p >= ps->end || *ps->p < '0' || *ps->p > '9') return NULL;
        while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9') ps->p++;
    }
    redu_json *v = node(ps, REDU_JSON_NUMBER);
    v->text = redu__strndup(ps->a, s, (size_t)(ps->p - s));
    void *old = redu__c_locale_enter();
    v->num = strtod(v->text, NULL);
    redu__c_locale_leave(old);
    return v;
}

static int lit(parser *ps, const char *w) {
    size_t n = strlen(w);
    if ((size_t)(ps->end - ps->p) < n || memcmp(ps->p, w, n) != 0) return 0;
    ps->p += n;
    return 1;
}

static redu_json *value(parser *ps) {
    ws(ps);
    if (ps->p >= ps->end) return NULL;
    if (++ps->depth > MAX_DEPTH) return NULL;
    redu_json *v = NULL;
    switch (*ps->p) {
    case '{': v = object(ps); break;
    case '[': v = array(ps); break;
    case '"': {
        const char *s;
        size_t n;
        if (str(ps, &s, &n)) {
            v = node(ps, REDU_JSON_STRING);
            v->text = s;
            v->len = n;
        }
        break;
    }
    case 't': if (lit(ps, "true")) { v = node(ps, REDU_JSON_BOOL); v->b = 1; } break;
    case 'f': if (lit(ps, "false")) v = node(ps, REDU_JSON_BOOL); break;
    case 'n': if (lit(ps, "null")) v = node(ps, REDU_JSON_NULL); break;
    default: v = number(ps); break;
    }
    ps->depth--;
    return v;
}

redu_json *redu__json_parse(redu__arena *a, const char *text, size_t len) {
    parser ps = {a, text, text + len, 0};
    redu_json *v = value(&ps);
    if (!v) return NULL;
    ws(&ps);
    return ps.p == ps.end ? v : NULL;
}

/* ---- public read functions ---------------------------------------------------------------------------------------- */

redu_json_type redu_json_type_of(const redu_json *v) { return v ? v->type : REDU_JSON_NULL; }

const redu_json *redu_json_get(const redu_json *obj, const char *key) {
    if (!obj || obj->type != REDU_JSON_OBJECT || !key) return NULL;
    /* the last of duplicate names wins, as JSON.parse does */
    for (size_t i = obj->n; i-- > 0;) if (strcmp(obj->keys[i], key) == 0) return obj->items[i];
    return NULL;
}

size_t redu_json_size(const redu_json *v) {
    return v && (v->type == REDU_JSON_ARRAY || v->type == REDU_JSON_OBJECT) ? v->n : 0;
}

const redu_json *redu_json_at(const redu_json *v, size_t i) {
    return v && (v->type == REDU_JSON_ARRAY || v->type == REDU_JSON_OBJECT) && i < v->n ? v->items[i] : NULL;
}

const char *redu_json_key_at(const redu_json *obj, size_t i) {
    return obj && obj->type == REDU_JSON_OBJECT && i < obj->n ? obj->keys[i] : NULL;
}

const char *redu_json_string(const redu_json *v, size_t *len) {
    if (!v || v->type != REDU_JSON_STRING) { if (len) *len = 0; return NULL; }
    if (len) *len = v->len;
    return v->text;
}

double redu_json_number(const redu_json *v) { return v && v->type == REDU_JSON_NUMBER ? v->num : 0; }

int redu_json_int64(const redu_json *v, int64_t *out) {
    if (!v || v->type != REDU_JSON_NUMBER) return 0;
    double d = v->num;
    if (!(d >= -9007199254740991.0 && d <= 9007199254740991.0) || floor(d) != d) return 0;
    if (out) *out = (int64_t)d;
    return 1;
}

const char *redu_json_number_text(const redu_json *v) { return v && v->type == REDU_JSON_NUMBER ? v->text : NULL; }

int redu_json_bool(const redu_json *v) { return v && v->type == REDU_JSON_BOOL && v->b; }

char *redu_json_text(const redu_json *v) {
    if (!v) return NULL;
    redu__buf b;
    redu__buf_init(&b);
    redu__jw_value(&b, v);
    redu__arena *a;
    char *out = redu__result_new(b.len + 1, &a);
    memcpy(out, b.data ? b.data : "", b.len);
    out[b.len] = 0;
    redu__buf_free(&b);
    return out;
}

/* ---- internal typed reads ---------------------------------------------------------------------------------------- */

int redu__json_is_obj(const redu_json *v) { return v && v->type == REDU_JSON_OBJECT; }
int redu__json_is_arr(const redu_json *v) { return v && v->type == REDU_JSON_ARRAY; }
int redu__json_is_str(const redu_json *v) { return v && v->type == REDU_JSON_STRING; }
int redu__json_is_num(const redu_json *v) { return v && v->type == REDU_JSON_NUMBER; }
int redu__json_is_bool(const redu_json *v) { return v && v->type == REDU_JSON_BOOL; }

int redu__json_has(const redu_json *obj, const char *key) {
    if (!obj || obj->type != REDU_JSON_OBJECT) return 0;
    for (size_t i = 0; i < obj->n; i++) if (strcmp(obj->keys[i], key) == 0) return 1;
    return 0;
}

void redu__json_remove(redu_json *obj, const char *key) {
    if (!obj || obj->type != REDU_JSON_OBJECT) return;
    size_t k = 0;
    for (size_t i = 0; i < obj->n; i++) {
        if (strcmp(obj->keys[i], key) == 0) continue;
        obj->keys[k] = obj->keys[i];
        obj->items[k] = obj->items[i];
        k++;
    }
    obj->n = k;
}

const char *redu__get_str(redu__arena *a, const redu_json *obj, const char *key) {
    const redu_json *v = redu_json_get(obj, key);
    (void)a; /* the parsed text already lives in the result's arena */
    return v && v->type == REDU_JSON_STRING ? v->text : NULL;
}

const char *redu__get_strn(redu__arena *a, const redu_json *obj, const char *key, size_t *len) {
    const redu_json *v = redu_json_get(obj, key);
    (void)a;
    if (v && v->type == REDU_JSON_STRING) { *len = v->len; return v->text; }
    *len = 0;
    return "";
}

int redu__get_int(const redu_json *obj, const char *key, int64_t *out) {
    return redu_json_int64(redu_json_get(obj, key), out);
}

int redu__get_num(const redu_json *obj, const char *key, double *out) {
    const redu_json *v = redu_json_get(obj, key);
    if (!v || v->type != REDU_JSON_NUMBER) return 0;
    *out = v->num;
    return 1;
}

int redu__get_bool(const redu_json *obj, const char *key) { return redu_json_bool(redu_json_get(obj, key)); }

const char *const *redu__get_strs(redu__arena *a, const redu_json *obj, const char *key, size_t *n) {
    const redu_json *v = redu_json_get(obj, key);
    *n = 0;
    if (!v || v->type != REDU_JSON_ARRAY) return NULL;
    const char **out = redu__alloc(a, (v->n ? v->n : 1) * sizeof *out);
    for (size_t i = 0; i < v->n; i++) if (v->items[i]->type == REDU_JSON_STRING) out[(*n)++] = v->items[i]->text;
    return out;
}

const char *const *redu__get_strs_any(redu__arena *a, const redu_json *obj, const char *key, size_t *n) {
    const redu_json *v = redu_json_get(obj, key);
    *n = 0;
    if (!v || v->type != REDU_JSON_ARRAY) return NULL;
    const char **out = redu__alloc(a, (v->n ? v->n : 1) * sizeof *out);
    for (size_t i = 0; i < v->n; i++) {
        const redu_json *it = v->items[i];
        if (it->type == REDU_JSON_STRING || it->type == REDU_JSON_NUMBER) out[(*n)++] = it->text;
    }
    return out;
}

/* ---- buffer and writer ------------------------------------------------------------------------------------------- */

void redu__buf_init(redu__buf *b) { memset(b, 0, sizeof *b); }

void redu__buf_free(redu__buf *b) {
    free(b->data);
    memset(b, 0, sizeof *b);
}

void redu__buf_put(redu__buf *b, const void *p, size_t n) {
    if (b->len + n + 1 > b->cap) {
        size_t nc = b->cap ? b->cap : 256;
        while (nc < b->len + n + 1) nc *= 2;
        char *d = realloc(b->data, nc);
        if (!d) { fputs("redu-sandbox-sdk: out of memory\n", stderr); abort(); }
        b->data = d;
        b->cap = nc;
    }
    if (n) memcpy(b->data + b->len, p, n);
    b->len += n;
    b->data[b->len] = 0;
}

void redu__buf_puts(redu__buf *b, const char *s) { redu__buf_put(b, s, strlen(s)); }

void redu__buf_printf(redu__buf *b, const char *fmt, ...) {
    char tmp[256];
    va_list ap, aq;
    va_start(ap, fmt);
    va_copy(aq, ap);
    int n = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (n < 0) { va_end(aq); return; }
    if ((size_t)n < sizeof tmp) {
        redu__buf_put(b, tmp, (size_t)n);
    } else {
        char *big = malloc((size_t)n + 1);
        if (!big) abort();
        vsnprintf(big, (size_t)n + 1, fmt, aq);
        redu__buf_put(b, big, (size_t)n);
        free(big);
    }
    va_end(aq);
}

char *redu__buf_take(redu__buf *b) {
    if (!b->data) redu__buf_put(b, "", 0);
    char *d = b->data;
    memset(b, 0, sizeof *b);
    return d;
}

static void sep(redu__buf *b) {
    if (b->after_key) { b->after_key = 0; return; }
    if (b->depth > 0) {
        if (!b->first[b->depth - 1]) redu__buf_put(b, ",", 1);
        b->first[b->depth - 1] = 0;
    }
}

static void open_c(redu__buf *b, char c) {
    sep(b);
    redu__buf_put(b, &c, 1);
    if (b->depth < (int)sizeof b->first) b->first[b->depth] = 1;
    b->depth++;
}

static void close_c(redu__buf *b, char c) {
    b->depth--;
    redu__buf_put(b, &c, 1);
}

void redu__jw_obj(redu__buf *b) { open_c(b, '{'); }
void redu__jw_end_obj(redu__buf *b) { close_c(b, '}'); }
void redu__jw_arr(redu__buf *b) { open_c(b, '['); }
void redu__jw_end_arr(redu__buf *b) { close_c(b, ']'); }

static void esc(redu__buf *b, const char *s, size_t n) {
    redu__buf_put(b, "\"", 1);
    size_t run = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        const char *rep = NULL;
        char u[8];
        if (c == '"') rep = "\\\"";
        else if (c == '\\') rep = "\\\\";
        else if (c == '\n') rep = "\\n";
        else if (c == '\r') rep = "\\r";
        else if (c == '\t') rep = "\\t";
        else if (c == '\b') rep = "\\b";
        else if (c == '\f') rep = "\\f";
        else if (c < 0x20) { snprintf(u, sizeof u, "\\u%04x", c); rep = u; }
        if (rep) {
            if (run) redu__buf_put(b, s + i - run, run);
            run = 0;
            redu__buf_puts(b, rep);
        } else {
            run++;
        }
    }
    if (run) redu__buf_put(b, s + n - run, run);
    redu__buf_put(b, "\"", 1);
}

void redu__jw_key(redu__buf *b, const char *key) {
    sep(b);
    esc(b, key, strlen(key));
    redu__buf_put(b, ":", 1);
    b->after_key = 1;
}

void redu__jw_strn(redu__buf *b, const char *s, size_t n) {
    sep(b);
    esc(b, s, n);
}

void redu__jw_str(redu__buf *b, const char *s) {
    if (!s) { redu__jw_null(b); return; }
    redu__jw_strn(b, s, strlen(s));
}

void redu__jw_int(redu__buf *b, int64_t v) {
    sep(b);
    redu__buf_printf(b, "%lld", (long long)v);
}

void redu__jw_num(redu__buf *b, double v) {
    sep(b);
    if (!isfinite(v)) { redu__buf_puts(b, "null"); return; }
    if (v == floor(v) && fabs(v) < 9007199254740992.0) { redu__buf_printf(b, "%.0f", v); return; }
    char tmp[40];
    void *old = redu__c_locale_enter();
    for (int prec = 1; prec <= 17; prec++) {
        snprintf(tmp, sizeof tmp, "%.*g", prec, v);
        if (strtod(tmp, NULL) == v) break;
    }
    redu__c_locale_leave(old);
    redu__buf_puts(b, tmp);
}

void redu__jw_bool(redu__buf *b, int v) {
    sep(b);
    redu__buf_puts(b, v ? "true" : "false");
}

void redu__jw_null(redu__buf *b) {
    sep(b);
    redu__buf_puts(b, "null");
}

void redu__jw_raw(redu__buf *b, const char *json) {
    sep(b);
    redu__buf_puts(b, json);
}

void redu__jw_value(redu__buf *b, const redu_json *v) {
    if (!v) { redu__jw_null(b); return; }
    switch (v->type) {
    case REDU_JSON_NULL: redu__jw_null(b); break;
    case REDU_JSON_BOOL: redu__jw_bool(b, v->b); break;
    case REDU_JSON_NUMBER: redu__jw_raw(b, v->text); break;
    case REDU_JSON_STRING: redu__jw_strn(b, v->text, v->len); break;
    case REDU_JSON_ARRAY:
        redu__jw_arr(b);
        for (size_t i = 0; i < v->n; i++) redu__jw_value(b, v->items[i]);
        redu__jw_end_arr(b);
        break;
    case REDU_JSON_OBJECT:
        redu__jw_obj(b);
        for (size_t i = 0; i < v->n; i++) {
            redu__jw_key(b, v->keys[i]);
            redu__jw_value(b, v->items[i]);
        }
        redu__jw_end_obj(b);
        break;
    }
}

void redu__jw_kstr(redu__buf *b, const char *key, const char *s) {
    if (!s) return;
    redu__jw_key(b, key);
    redu__jw_str(b, s);
}

void redu__jw_kint(redu__buf *b, const char *key, redu_opt_int v) {
    if (!v.set) return;
    redu__jw_key(b, key);
    redu__jw_int(b, v.value);
}

void redu__jw_knum(redu__buf *b, const char *key, redu_opt_num v) {
    if (!v.set) return;
    redu__jw_key(b, key);
    redu__jw_num(b, v.value);
}

void redu__jw_kbool(redu__buf *b, const char *key, redu_opt_bool v) {
    if (!v.set) return;
    redu__jw_key(b, key);
    redu__jw_bool(b, v.value);
}

void redu__jw_kstrs(redu__buf *b, const char *key, const char *const *items, size_t n) {
    if (!items) return;
    redu__jw_key(b, key);
    redu__jw_arr(b);
    for (size_t i = 0; i < n; i++) redu__jw_str(b, items[i]);
    redu__jw_end_arr(b);
}

void redu__jw_kenv(redu__buf *b, const char *key, const redu_kv *env, size_t n) {
    if (!env) return;
    redu__jw_key(b, key);
    redu__jw_obj(b);
    for (size_t i = 0; i < n; i++) {
        redu__jw_key(b, env[i].name ? env[i].name : "");
        redu__jw_str(b, env[i].value ? env[i].value : "");
    }
    redu__jw_end_obj(b);
}
