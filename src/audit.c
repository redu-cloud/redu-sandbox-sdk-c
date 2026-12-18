/* The audit log, and the check of its hash chain.
 *
 * The chain is checked as redu's capability text for GET /v1/sandboxes/:id/audit describes it (21 Nov 2026):
 *  - seq counts 1, 2, 3 without gaps;
 *  - h is the SHA-256, in lowercase hex, of the record without its h, serialized as Python's
 *    json.dumps(record, sort_keys=True, separators=(",", ":")) writes it (keys sorted at every level, no whitespace,
 *    ASCII only: \" and \\, \b \f \n \r \t, and every other character outside space to ~ as \uXXXX in lowercase hex;
 *    floats as Python writes them), as UTF-8;
 *  - prev is the h of the record before it, and 64 zeros for seq 1.
 *
 * A record is checked from its own text as redu answered it: t_ns and mono_ns are past 2^53, and 12.0 must stay a
 * float. So this file has its own small JSON reader that keeps each number as it was spelled and each string as its
 * UTF-16 code units (a lone surrogate included, as the other redu SDKs read it), and writes the text Python would. Its
 * SHA-256 is its own.
 */
#include "internal.h"

#include <errno.h>
#include <math.h>

/* Used by the tests as the TypeScript tests use theirs (they are not part of the API). */
void redu__sha256_hex(const void *data, size_t len, char out[65]);
const char *redu__audit_py_float(double x, char buf[40]);
long redu__audit_event_texts(redu__arena *a, const char *body, size_t len, const char *const **out);

/* ---- SHA-256 (FIPS 180-4) ---------------------------------------------------------------------------------------- */

static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
    0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
    0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
    0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
};

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(uint32_t H[8], const unsigned char *p) {
    uint32_t W[64];
    for (int t = 0; t < 16; t++)
        W[t] = (uint32_t)p[4 * t] << 24 | (uint32_t)p[4 * t + 1] << 16 | (uint32_t)p[4 * t + 2] << 8 | p[4 * t + 3];
    for (int t = 16; t < 64; t++) {
        uint32_t s0 = ROTR(W[t - 15], 7) ^ ROTR(W[t - 15], 18) ^ (W[t - 15] >> 3);
        uint32_t s1 = ROTR(W[t - 2], 17) ^ ROTR(W[t - 2], 19) ^ (W[t - 2] >> 10);
        W[t] = W[t - 16] + s0 + W[t - 7] + s1;
    }
    uint32_t a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
    for (int t = 0; t < 64; t++) {
        uint32_t S1 = ROTR(e, 6) ^ ROTR(e, 11) ^ ROTR(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + K256[t] + W[t];
        uint32_t S0 = ROTR(a, 2) ^ ROTR(a, 13) ^ ROTR(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
}

/* SHA-256 of len bytes, in lowercase hex. */
void redu__sha256_hex(const void *data, size_t len, char out[65]) {
    uint32_t H[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    const unsigned char *p = data;
    size_t whole = len / 64 * 64;
    for (size_t off = 0; off < whole; off += 64) sha256_block(H, p + off);
    /* the last bytes, the 0x80, zeros and the length in bits: one block or two */
    unsigned char tail[128];
    size_t rest = len - whole;
    memset(tail, 0, sizeof tail);
    if (rest) memcpy(tail, p + whole, rest);
    tail[rest] = 0x80;
    size_t tn = rest + 9 <= 64 ? 64 : 128;
    uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) tail[tn - 1 - i] = (unsigned char)(bits >> (8 * i));
    sha256_block(H, tail);
    if (tn == 128) sha256_block(H, tail + 64);
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 8; j++) out[i * 8 + j] = hex[(H[i] >> (28 - 4 * j)) & 15];
    out[64] = 0;
}

/* ---- Python's repr of a float -------------------------------------------------------------------------------------- */

/* One step up or down in the last of p digits (d[0] is never 0): the next p-digit decimal on that side. */
static void step_digits(char *d, int p, int *exp10, int up) {
    int i = p - 1;
    if (up) {
        while (i >= 0 && d[i] == '9') d[i--] = '0';
        if (i < 0) {
            d[0] = '1';
            (*exp10)++;
        } else {
            d[i]++;
        }
    } else {
        while (i >= 0 && d[i] == '0') d[i--] = '9';
        d[i]--;
        if (d[0] == '0') { /* 100 down to 099: the next lower p-digit decimal is 999 a decade below */
            memset(d, '9', (size_t)p);
            (*exp10)--;
        }
    }
}

/* The p-digit decimal d.ddd * 10^exp10 read back as a double. */
static double digits_value(const char *d, int p, int exp10) {
    char s[48];
    int k = 0;
    s[k++] = d[0];
    if (p > 1) {
        s[k++] = '.';
        memcpy(s + k, d + 1, (size_t)p - 1);
        k += p - 1;
    }
    snprintf(s + k, sizeof s - (size_t)k, "e%d", exp10);
    return strtod(s, NULL);
}

/* The shortest digits that read back as x (> 0, finite), the closest of them: digits with no trailing zeros, and the
 * place of the decimal point (x = 0.digits * 10^decpt). */
static void shortest_digits(double x, char *out, int *decpt) {
    char d[24];
    int exp10 = 0, p;
    for (p = 1; p <= 17; p++) {
        char s[48];
        snprintf(s, sizeof s, "%.*e", p - 1, x);
        /* s is d[.ddd]e[+-]XX: its digits and exponent */
        int k = 0;
        const char *q = s;
        for (; *q && *q != 'e'; q++) if (*q >= '0' && *q <= '9') d[k++] = *q;
        exp10 = atoi(q + 1);
        double got = strtod(s, NULL);
        if (got == x) break;
        /* the closest p-digit decimal does not read back: only its neighbour across x can */
        step_digits(d, p, &exp10, got < x);
        if (digits_value(d, p, exp10) == x) break;
    }
    if (p > 17) p = 17; /* never: 17 digits always read back */
    while (p > 1 && d[p - 1] == '0') p--;
    memcpy(out, d, (size_t)p);
    out[p] = 0;
    *decpt = exp10 + 1;
}

/* Python's repr of a float (float_repr_style "short"): the shortest digits that give the double back, written plainly
 * when its decimal point is -4 < decpt <= 16 (with ".0" when it has no fraction), else as d.ddde+XX (at least two
 * exponent digits). json.dumps writes inf as Infinity. */
const char *redu__audit_py_float(double x, char buf[40]) {
    if (isnan(x)) return strcpy(buf, "NaN");
    if (isinf(x)) return strcpy(buf, x > 0 ? "Infinity" : "-Infinity");
    if (x == 0) return strcpy(buf, signbit(x) ? "-0.0" : "0.0");
    char d[24];
    int decpt;
    shortest_digits(fabs(x), d, &decpt);
    int n = (int)strlen(d);
    char *o = buf;
    if (x < 0) *o++ = '-';
    if (decpt > -4 && decpt <= 16) {
        if (decpt <= 0) {
            *o++ = '0';
            *o++ = '.';
            for (int i = 0; i < -decpt; i++) *o++ = '0';
            memcpy(o, d, (size_t)n);
            o += n;
        } else if (decpt >= n) {
            memcpy(o, d, (size_t)n);
            o += n;
            for (int i = 0; i < decpt - n; i++) *o++ = '0';
            *o++ = '.';
            *o++ = '0';
        } else {
            memcpy(o, d, (size_t)decpt);
            o += decpt;
            *o++ = '.';
            memcpy(o, d + decpt, (size_t)(n - decpt));
            o += n - decpt;
        }
        *o = 0;
        return buf;
    }
    int e = decpt - 1;
    *o++ = d[0];
    if (n > 1) {
        *o++ = '.';
        memcpy(o, d + 1, (size_t)n - 1);
        o += n - 1;
    }
    snprintf(o, 16, "e%c%02d", e < 0 ? '-' : '+', e < 0 ? -e : e);
    return buf;
}

/* ---- a JSON reader that keeps what the chain needs ----------------------------------------------------------------- */

/* A string as its UTF-16 code units. */
typedef struct u16s {
    const uint16_t *u;
    size_t n;
} u16s;

enum { N_OBJ, N_ARR, N_STR, N_NUM, N_LIT };

typedef struct node {
    int t;
    size_t n;                  /* members or items */
    u16s s;                    /* a string */
    const char *text;          /* a number's or a literal's text, as spelled */
    size_t tlen;
    struct node **v;           /* items, or member values */
    u16s *k;                   /* member names */
} node;

/* A strict JSON reader (RFC 8259, as Python's json.loads reads it, but for NaN and Infinity, which it refuses), over
 * UTF-8 bytes. With no arena it only checks and skips. */
typedef struct rd {
    const unsigned char *s;
    size_t n, i;
    redu__arena *a;
    char err[96];
} rd;

/* Why the text is not JSON, where (a byte offset) when at_set. */
static int bad(rd *r, const char *what, int at_set, size_t at) {
    if (at_set) snprintf(r->err, sizeof r->err, "%s at %zu", what, at);
    else snprintf(r->err, sizeof r->err, "%s", what);
    return 0;
}

static void rd_ws(rd *r) {
    while (r->i < r->n && (r->s[r->i] == ' ' || r->s[r->i] == '\t' || r->s[r->i] == '\n' || r->s[r->i] == '\r')) r->i++;
}

/* One character of UTF-8 from s (n bytes left), as a browser's decoder reads it: a bad sequence is one U+FFFD, and the
 * byte that broke it is read again. The bytes it took. */
static size_t utf8_one(const unsigned char *s, size_t n, uint32_t *cp) {
    unsigned b = s[0], lo = 0x80, hi = 0xBF;
    size_t need;
    uint32_t c;
    if (b < 0x80) { *cp = b; return 1; }
    if (b >= 0xC2 && b <= 0xDF) { need = 1; c = b & 0x1F; }
    else if (b >= 0xE0 && b <= 0xEF) { need = 2; c = b & 0x0F; if (b == 0xE0) lo = 0xA0; if (b == 0xED) hi = 0x9F; }
    else if (b >= 0xF0 && b <= 0xF4) { need = 3; c = b & 0x07; if (b == 0xF0) lo = 0x90; if (b == 0xF4) hi = 0x8F; }
    else { *cp = 0xFFFD; return 1; }
    size_t k;
    for (k = 1; k <= need; k++) {
        if (k >= n || s[k] < lo || s[k] > hi) { *cp = 0xFFFD; return k; }
        lo = 0x80;
        hi = 0xBF;
        c = (c << 6) | (s[k] & 0x3F);
    }
    *cp = c;
    return k;
}

typedef struct u16buf {
    uint16_t *u;
    size_t n, cap;
} u16buf;

static void u16_put(u16buf *b, uint16_t c) {
    if (b->n == b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 32;
        uint16_t *nu = realloc(b->u, nc * sizeof *nu);
        if (!nu) abort();
        b->u = nu;
        b->cap = nc;
    }
    b->u[b->n++] = c;
}

static int hexval(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* A string at its opening quote: its code units into *out (when the reader keeps them). \uXXXX escapes as written, so
 * a lone surrogate stays one. */
static int rd_string(rd *r, u16s *out) {
    u16buf b = {0};
    int keep = r->a != NULL && out != NULL;
    r->i++;
    for (;;) {
        if (r->i >= r->n) { free(b.u); return bad(r, "an unterminated string", 0, 0); }
        unsigned c = r->s[r->i];
        if (c == '"') { r->i++; break; }
        if (c < 0x20) { free(b.u); return bad(r, "a control character in a string", 1, r->i); }
        if (c != '\\') {
            uint32_t cp;
            r->i += utf8_one(r->s + r->i, r->n - r->i, &cp);
            if (keep) {
                if (cp >= 0x10000) {
                    cp -= 0x10000;
                    u16_put(&b, (uint16_t)(0xD800 + (cp >> 10)));
                    u16_put(&b, (uint16_t)(0xDC00 + (cp & 0x3FF)));
                } else {
                    u16_put(&b, (uint16_t)cp);
                }
            }
            continue;
        }
        unsigned e = r->i + 1 < r->n ? r->s[r->i + 1] : 0;
        r->i += 2;
        uint16_t u;
        switch (e) {
        case '"': u = '"'; break;
        case '\\': u = '\\'; break;
        case '/': u = '/'; break;
        case 'b': u = '\b'; break;
        case 'f': u = '\f'; break;
        case 'n': u = '\n'; break;
        case 'r': u = '\r'; break;
        case 't': u = '\t'; break;
        case 'u': {
            unsigned v = 0;
            for (int k = 0; k < 4; k++) {
                int h = r->i + (size_t)k < r->n ? hexval(r->s[r->i + (size_t)k]) : -1;
                if (h < 0) { free(b.u); return bad(r, "a bad \\u escape", 1, r->i); }
                v = v << 4 | (unsigned)h;
            }
            r->i += 4;
            u = (uint16_t)v;
            break;
        }
        default: free(b.u); return bad(r, "a bad escape", 1, r->i - 1);
        }
        if (keep) u16_put(&b, u);
    }
    if (keep) {
        uint16_t *u = redu__alloc(r->a, (b.n ? b.n : 1) * sizeof *u);
        if (b.n) memcpy(u, b.u, b.n * sizeof *u);
        out->u = u;
        out->n = b.n;
    }
    free(b.u);
    return 1;
}

static int is_digit(const rd *r, size_t i) { return i < r->n && r->s[i] >= '0' && r->s[i] <= '9'; }

static int rd_value(rd *r, int depth, node **out);

static node *new_node(rd *r, int t) {
    if (!r->a) return NULL;
    node *v = redu__alloc(r->a, sizeof *v);
    v->t = t;
    return v;
}

/* Adds an item (and a name) to a container being read, growing its arrays in the arena. */
static void push(rd *r, node *c, size_t *cap, node *item, const u16s *key) {
    if (!c) return;
    if (c->n == *cap) {
        size_t nc = *cap ? *cap * 2 : 8;
        node **nv = redu__alloc(r->a, nc * sizeof *nv);
        if (*cap) memcpy(nv, c->v, *cap * sizeof *nv);
        c->v = nv;
        if (key) {
            u16s *nk = redu__alloc(r->a, nc * sizeof *nk);
            if (*cap) memcpy(nk, c->k, *cap * sizeof *nk);
            c->k = nk;
        }
        *cap = nc;
    }
    if (key) c->k[c->n] = *key;
    c->v[c->n++] = item;
}

static int rd_object(rd *r, int depth, node **out) {
    r->i++;
    node *o = new_node(r, N_OBJ);
    size_t cap = 0;
    *out = o;
    rd_ws(r);
    if (r->i < r->n && r->s[r->i] == '}') { r->i++; return 1; }
    for (;;) {
        rd_ws(r);
        if (r->i >= r->n || r->s[r->i] != '"') return bad(r, "no key", 1, r->i);
        u16s k = {0};
        if (!rd_string(r, &k)) return 0;
        rd_ws(r);
        if (r->i >= r->n || r->s[r->i] != ':') return bad(r, "no :", 1, r->i);
        r->i++;
        node *v;
        if (!rd_value(r, depth + 1, &v)) return 0;
        push(r, o, &cap, v, &k);
        rd_ws(r);
        unsigned c = r->i < r->n ? r->s[r->i] : 0;
        r->i++;
        if (c == '}') return 1;
        if (c != ',') return bad(r, "no , or }", 1, r->i - 1);
    }
}

static int rd_array(rd *r, int depth, node **out) {
    r->i++;
    node *o = new_node(r, N_ARR);
    size_t cap = 0;
    *out = o;
    rd_ws(r);
    if (r->i < r->n && r->s[r->i] == ']') { r->i++; return 1; }
    for (;;) {
        node *v;
        if (!rd_value(r, depth + 1, &v)) return 0;
        push(r, o, &cap, v, NULL);
        rd_ws(r);
        unsigned c = r->i < r->n ? r->s[r->i] : 0;
        r->i++;
        if (c == ']') return 1;
        if (c != ',') return bad(r, "no , or ]", 1, r->i - 1);
    }
}

static int rd_value(rd *r, int depth, node **out) {
    *out = NULL;
    if (depth > 512) return bad(r, "nested too deeply", 0, 0);
    rd_ws(r);
    if (r->i >= r->n) return bad(r, "no JSON value", 1, r->i);
    unsigned c = r->s[r->i];
    if (c == '{') return rd_object(r, depth, out);
    if (c == '[') return rd_array(r, depth, out);
    if (c == '"') {
        node *v = new_node(r, N_STR);
        *out = v;
        return rd_string(r, v ? &v->s : NULL);
    }
    static const char *const lits[] = {"true", "false", "null"};
    for (int k = 0; k < 3; k++) {
        size_t ln = strlen(lits[k]);
        if (r->n - r->i >= ln && memcmp(r->s + r->i, lits[k], ln) == 0) {
            node *v = new_node(r, N_LIT);
            if (v) {
                v->text = lits[k];
                v->tlen = ln;
            }
            r->i += ln;
            *out = v;
            return 1;
        }
    }
    /* -?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)? */
    size_t start = r->i, i = r->i;
    if (i < r->n && r->s[i] == '-') i++;
    if (i < r->n && r->s[i] == '0') i++;
    else if (i < r->n && r->s[i] >= '1' && r->s[i] <= '9') while (is_digit(r, i)) i++;
    else return bad(r, "no JSON value", 1, start);
    if (i < r->n && r->s[i] == '.' && is_digit(r, i + 1)) {
        i++;
        while (is_digit(r, i)) i++;
    }
    if (i < r->n && (r->s[i] == 'e' || r->s[i] == 'E')) {
        size_t j = i + 1;
        if (j < r->n && (r->s[j] == '+' || r->s[j] == '-')) j++;
        if (is_digit(r, j)) {
            i = j;
            while (is_digit(r, i)) i++;
        }
    }
    r->i = i;
    node *v = new_node(r, N_NUM);
    if (v) {
        v->text = (const char *)r->s + start;
        v->tlen = i - start;
    }
    *out = v;
    return 1;
}

/* One whole JSON text into nodes in the arena, or NULL with r->err set. */
static node *parse_whole(rd *r, redu__arena *a, const char *text, size_t len) {
    memset(r, 0, sizeof *r);
    r->s = (const unsigned char *)text;
    r->n = len;
    r->a = a;
    node *v;
    if (!rd_value(r, 0, &v)) return NULL;
    rd_ws(r);
    if (r->i != r->n) {
        bad(r, "text after the value", 1, r->i);
        return NULL;
    }
    return v;
}

/* ---- the text Python writes ---------------------------------------------------------------------------------------- */

/* Python's json.dumps of a string with ensure_ascii: each UTF-16 code unit outside space to ~ as \uXXXX. */
static void py_string(redu__buf *b, const u16s *s) {
    static const char hex[] = "0123456789abcdef";
    redu__buf_put(b, "\"", 1);
    for (size_t i = 0; i < s->n; i++) {
        uint16_t c = s->u[i];
        char one[7];
        if (c == '"') redu__buf_put(b, "\\\"", 2);
        else if (c == '\\') redu__buf_put(b, "\\\\", 2);
        else if (c >= 0x20 && c <= 0x7e) { one[0] = (char)c; redu__buf_put(b, one, 1); }
        else if (c == '\n') redu__buf_put(b, "\\n", 2);
        else if (c == '\r') redu__buf_put(b, "\\r", 2);
        else if (c == '\t') redu__buf_put(b, "\\t", 2);
        else if (c == '\b') redu__buf_put(b, "\\b", 2);
        else if (c == '\f') redu__buf_put(b, "\\f", 2);
        else {
            one[0] = '\\';
            one[1] = 'u';
            one[2] = hex[c >> 12];
            one[3] = hex[(c >> 8) & 15];
            one[4] = hex[(c >> 4) & 15];
            one[5] = hex[c & 15];
            redu__buf_put(b, one, 6);
        }
    }
    redu__buf_put(b, "\"", 1);
}

/* A number as Python's json reads and writes it: an int keeps its digits (-0 is 0), a float is written as repr. */
static void py_number(redu__buf *b, const node *v) {
    int is_float = 0;
    for (size_t i = 0; i < v->tlen; i++)
        if (v->text[i] == '.' || v->text[i] == 'e' || v->text[i] == 'E') is_float = 1;
    if (!is_float) {
        if (v->tlen == 2 && v->text[0] == '-' && v->text[1] == '0') redu__buf_put(b, "0", 1);
        else redu__buf_put(b, v->text, v->tlen);
        return;
    }
    char tmp[400];
    size_t n = v->tlen < sizeof tmp ? v->tlen : sizeof tmp - 1;
    char *heap = NULL;
    const char *t = tmp;
    if (v->tlen >= sizeof tmp) {
        heap = malloc(v->tlen + 1);
        if (!heap) abort();
        memcpy(heap, v->text, v->tlen);
        heap[v->tlen] = 0;
        t = heap;
    } else {
        memcpy(tmp, v->text, n);
        tmp[n] = 0;
    }
    char out[40];
    redu__buf_puts(b, redu__audit_py_float(strtod(t, NULL), out));
    free(heap);
}

/* The code point at i of s (a surrogate pair is one), and how many units it took. */
static uint32_t code_point_at(const u16s *s, size_t i, size_t *units) {
    uint16_t c = s->u[i];
    if (c >= 0xD800 && c <= 0xDBFF && i + 1 < s->n && s->u[i + 1] >= 0xDC00 && s->u[i + 1] <= 0xDFFF) {
        *units = 2;
        return 0x10000 + (((uint32_t)c - 0xD800) << 10) + (s->u[i + 1] - 0xDC00);
    }
    *units = 1;
    return c;
}

/* Python's str order: by code point, so an astral character (a surrogate pair) sorts after U+FFFF. */
static int by_code_point(const u16s *a, const u16s *b) {
    size_t i = 0, j = 0;
    while (i < a->n && j < b->n) {
        size_t ua, ub;
        uint32_t x = code_point_at(a, i, &ua), y = code_point_at(b, j, &ub);
        if (x != y) return x < y ? -1 : 1;
        i += ua;
        j += ub;
    }
    size_t ra = a->n - i, rb = b->n - j;
    return ra < rb ? -1 : ra > rb ? 1 : 0;
}

typedef struct member {
    const u16s *k;
    const node *v;
    size_t at;
} member;

static int member_cmp(const void *pa, const void *pb) {
    const member *a = pa, *b = pb;
    int c = by_code_point(a->k, b->k);
    if (c) return c;
    return a->at < b->at ? -1 : a->at > b->at ? 1 : 0;
}

static int is_ascii_key(const u16s *k, const char *s) {
    size_t n = strlen(s);
    if (k->n != n) return 0;
    for (size_t i = 0; i < n; i++) if (k->u[i] != (unsigned char)s[i]) return 0;
    return 1;
}

static void dumps(redu__buf *b, const node *v, const char *skip_key) {
    switch (v->t) {
    case N_OBJ: {
        /* a dict: a key given twice keeps its last value, as Python's json.loads keeps it */
        member *m = malloc((v->n ? v->n : 1) * sizeof *m);
        if (!m) abort();
        size_t n = 0;
        for (size_t i = 0; i < v->n; i++) {
            if (skip_key && is_ascii_key(&v->k[i], skip_key)) continue;
            m[n].k = &v->k[i];
            m[n].v = v->v[i];
            m[n].at = i;
            n++;
        }
        qsort(m, n, sizeof *m, member_cmp);
        redu__buf_put(b, "{", 1);
        int first = 1;
        for (size_t i = 0; i < n; i++) {
            /* of equal keys, sorted by their place, only the last is written */
            if (i + 1 < n && by_code_point(m[i].k, m[i + 1].k) == 0) continue;
            if (!first) redu__buf_put(b, ",", 1);
            first = 0;
            py_string(b, m[i].k);
            redu__buf_put(b, ":", 1);
            dumps(b, m[i].v, NULL);
        }
        redu__buf_put(b, "}", 1);
        free(m);
        return;
    }
    case N_ARR:
        redu__buf_put(b, "[", 1);
        for (size_t i = 0; i < v->n; i++) {
            if (i) redu__buf_put(b, ",", 1);
            dumps(b, v->v[i], NULL);
        }
        redu__buf_put(b, "]", 1);
        return;
    case N_STR: py_string(b, &v->s); return;
    case N_NUM: py_number(b, v); return;
    default: redu__buf_put(b, v->text, v->tlen); return;
    }
}

/* The canonical text of a parsed record (an object), as a malloc'd buffer's contents. */
static void canonical(redu__buf *b, const node *record) { dumps(b, record, "h"); }

redu_error *redu_audit_canonical_text(const char *raw, char **out) {
    *out = NULL;
    if (!raw) return redu__invalid("Not a record's JSON text: give a record's raw text.");
    redu__arena *a = redu__arena_new();
    rd r;
    node *n = parse_whole(&r, a, raw, strlen(raw));
    if (!n) {
        redu_error *e = redu__invalid("Not a record's JSON text: %s", r.err);
        redu__arena_free(a);
        return e;
    }
    if (n->t != N_OBJ) {
        redu__arena_free(a);
        return redu__invalid("Not a record's JSON text: a record is a JSON object.");
    }
    redu__buf b;
    redu__buf_init(&b);
    canonical(&b, n);
    redu__arena_free(a);
    redu__arena *ra;
    char *s = redu__result_new(b.len + 1, &ra);
    if (b.len) memcpy(s, b.data, b.len);
    s[b.len] = 0;
    redu__buf_free(&b);
    *out = s;
    return NULL;
}

redu_error *redu_audit_record_hash(const char *raw, char **out) {
    *out = NULL;
    char *text;
    redu_error *e = redu_audit_canonical_text(raw, &text);
    if (e) return e;
    redu__arena *a;
    char *h = redu__result_new(65, &a);
    redu__sha256_hex(text, strlen(text), h);
    redu_free(text);
    *out = h;
    return NULL;
}

/* ---- the check --------------------------------------------------------------------------------------------------- */

/* An object's member by name: the last one, as a dict keeps it. */
static const node *field(const node *o, const char *k) {
    const node *found = NULL;
    for (size_t i = 0; i < o->n; i++) if (is_ascii_key(&o->k[i], k)) found = o->v[i];
    return found;
}

/* A string node as ASCII text, when it is one (h and prev). */
static int ascii_of(const node *v, char *out, size_t cap) {
    if (!v || v->t != N_STR || v->s.n >= cap) return 0;
    for (size_t i = 0; i < v->s.n; i++) {
        if (v->s.u[i] > 0x7e || v->s.u[i] < 0x20) return 0;
        out[i] = (char)v->s.u[i];
    }
    out[v->s.n] = 0;
    return 1;
}

static int is_hex64(const char *s) {
    if (strlen(s) != 64) return 0;
    for (int i = 0; i < 64; i++) if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return 0;
    return 1;
}

/* A whole seq: digits only, a safe integer (2^53 - 1 at most). */
static int seq_of(const node *v, int64_t *out) {
    if (!v || v->t != N_NUM || v->tlen == 0 || v->tlen > 16) return 0;
    int64_t x = 0;
    for (size_t i = 0; i < v->tlen; i++) {
        if (v->text[i] < '0' || v->text[i] > '9') return 0;
        x = x * 10 + (v->text[i] - '0');
    }
    if (x > 9007199254740991LL) return 0;
    *out = x;
    return 1;
}

typedef struct check {
    redu__arena *a;
    redu_audit_chain_result *res;
} check;

static void fail(check *k, size_t index, int has_seq, int64_t seq, const char *reason, const char *fmt, ...)
    __attribute__((format(printf, 6, 7)));
static void fail(check *k, size_t index, int has_seq, int64_t seq, const char *reason, const char *fmt, ...) {
    redu_audit_chain_problem *p = redu__alloc(k->a, sizeof *p);
    p->index = index;
    p->has_seq = has_seq;
    p->seq = has_seq ? seq : 0;
    p->reason = reason;
    va_list ap;
    va_start(ap, fmt);
    char msg[512];
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    p->message = redu__strdup(k->a, msg);
    k->res->ok = 0;
    k->res->problem = p;
}

redu_error *redu_verify_audit_chain(const char *const *records, size_t count, const redu_audit_chain_options *o,
                                    redu_audit_chain_result **out) {
    *out = NULL;
    if (!records && count) return redu__invalid("records must not be NULL when count is not 0.");
    int chain = !(o && o->chain.set && !o->chain.value);
    const redu_audit_chain_point *after = o ? o->after : NULL;
    int64_t expect_seq = after ? after->seq + 1 : 1;
    char prev_h[65];
    snprintf(prev_h, sizeof prev_h, "%.64s", after ? after->h : REDU_AUDIT_CHAIN_START);

    redu__arena *a;
    redu_audit_chain_result *res = redu__result_new(sizeof *res, &a);
    res->ok = 1;
    check k = {a, res};
    redu__arena *tmp = NULL;
    for (size_t index = 0; index < count; index++) {
        redu__arena_free(tmp);
        tmp = redu__arena_new();
        const char *raw = records[index];
        if (!raw) {
            fail(&k, index, 0, 0, REDU_AUDIT_CHAIN_NOT_A_RECORD, "Not a record's text: give each record's raw text.");
            break;
        }
        rd r;
        node *n = parse_whole(&r, tmp, raw, strlen(raw));
        if (!n) {
            fail(&k, index, 0, 0, REDU_AUDIT_CHAIN_NOT_A_RECORD, "Not a record's JSON text: %s", r.err);
            break;
        }
        if (n->t != N_OBJ) {
            fail(&k, index, 0, 0, REDU_AUDIT_CHAIN_NOT_A_RECORD, "Not a record: a record is a JSON object.");
            break;
        }
        int64_t seq = 0;
        int has_seq = seq_of(field(n, "seq"), &seq);
        char h[65];
        int has_h = ascii_of(field(n, "h"), h, sizeof h) && is_hex64(h);
        const node *w = field(n, "withheld");
        int is_withheld = w && w->t == N_STR;
        if (!has_seq || !has_h) {
            fail(&k, index, has_seq, seq, REDU_AUDIT_CHAIN_NOT_A_RECORD, "%s",
                 is_withheld ? "A withheld record without its seq or h: the order cannot be checked across it."
                             : "Not a record: it has no whole seq or no 64-hex h.");
            break;
        }
        if (chain) {
            if (seq != expect_seq) {
                if (!after && index == 0 && seq != 1)
                    fail(&k, index, 1, seq, REDU_AUDIT_CHAIN_SEQ_GAP,
                         "The first record is seq %lld, not 1: read from since=0, or give after (the seq and h of the "
                         "record before it).", (long long)seq);
                else
                    fail(&k, index, 1, seq, REDU_AUDIT_CHAIN_SEQ_GAP,
                         "Expected seq %lld, found %lld: a record is missing or out of order.", (long long)expect_seq,
                         (long long)seq);
                break;
            }
            const node *pv = field(n, "prev");
            char prev[65];
            if (!ascii_of(pv, prev, sizeof prev) || strcmp(prev, prev_h) != 0) {
                fail(&k, index, 1, seq, REDU_AUDIT_CHAIN_PREV_MISMATCH,
                     "Its prev is not the h of the record before it (%s).", prev_h);
                break;
            }
        }
        if (is_withheld) {
            res->withheld++;
        } else {
            redu__buf b;
            redu__buf_init(&b);
            canonical(&b, n);
            char want[65];
            redu__sha256_hex(b.data ? b.data : "", b.len, want);
            redu__buf_free(&b);
            if (strcmp(want, h) != 0) {
                fail(&k, index, 1, seq, REDU_AUDIT_CHAIN_HASH_MISMATCH,
                     "Its h is %s, but its text hashes to %s: the record was changed.", h, want);
                break;
            }
            res->checked++;
        }
        res->has_last = 1;
        res->last.seq = seq;
        memcpy(res->last.h, h, sizeof h);
        memcpy(prev_h, h, sizeof h);
        expect_seq = seq + 1;
    }
    redu__arena_free(tmp);
    *out = res;
    return NULL;
}

/* ---- the page's own texts ------------------------------------------------------------------------------------------ */

/* Each event's own text in a 200 of the audit log ({"events":[...],"next_since":N,"more":B}), in order (copied into
 * the arena), or -1 when the body is not such an object. The last "events" wins, as JSON.parse keeps it. */
long redu__audit_event_texts(redu__arena *a, const char *body, size_t len, const char *const **out) {
    *out = NULL;
    rd r;
    memset(&r, 0, sizeof r);
    r.s = (const unsigned char *)body;
    r.n = len;
    redu__arena *keys = redu__arena_new(); /* the member names, read to find "events" */
    const char **texts = NULL;
    long count = -1;
    size_t cap = 0;
    int ok = 0;
    rd_ws(&r);
    if (r.i >= r.n || r.s[r.i] != '{') goto done;
    r.i++;
    rd_ws(&r);
    if (r.i < r.n && r.s[r.i] == '}') goto done;
    for (;;) {
        rd_ws(&r);
        if (r.i >= r.n || r.s[r.i] != '"') goto done;
        u16s k = {0};
        r.a = keys;
        int got = rd_string(&r, &k);
        r.a = NULL;
        if (!got) goto done;
        rd_ws(&r);
        if (r.i >= r.n || r.s[r.i] != ':') goto done;
        r.i++;
        rd_ws(&r);
        int events = is_ascii_key(&k, "events");
        if (events && r.i < r.n && r.s[r.i] == '[') {
            count = 0;
            r.i++;
            rd_ws(&r);
            if (r.i < r.n && r.s[r.i] == ']') {
                r.i++;
            } else {
                for (;;) {
                    rd_ws(&r);
                    size_t start = r.i;
                    node *skip;
                    if (!rd_value(&r, 0, &skip)) goto done;
                    if ((size_t)count == cap) {
                        size_t nc = cap ? cap * 2 : 16;
                        const char **nt = redu__alloc(a, nc * sizeof *nt);
                        if (cap) memcpy(nt, texts, cap * sizeof *nt);
                        texts = nt;
                        cap = nc;
                    }
                    texts[count++] = redu__strndup(a, body + start, r.i - start);
                    rd_ws(&r);
                    unsigned c = r.i < r.n ? r.s[r.i] : 0;
                    r.i++;
                    if (c == ']') break;
                    if (c != ',') goto done;
                }
            }
        } else {
            if (events) count = -1;
            node *skip;
            if (!rd_value(&r, 0, &skip)) goto done;
        }
        rd_ws(&r);
        unsigned c = r.i < r.n ? r.s[r.i] : 0;
        r.i++;
        if (c == '}') break;
        if (c != ',') goto done;
    }
    rd_ws(&r);
    ok = r.i == r.n;
done:
    redu__arena_free(keys);
    if (!ok || count < 0) return -1;
    if (!texts) texts = redu__alloc(a, sizeof *texts);
    *out = texts;
    return count;
}

/* ---- the audit log ------------------------------------------------------------------------------------------------- */

/* A whole number exactly as its text spells it (t_ns and mono_ns are past 2^53), else as a double that is one. */
static int exact_int(const redu_json *v, int64_t *out) {
    const char *t = redu_json_number_text(v);
    if (!t) return 0;
    size_t i = t[0] == '-' ? 1 : 0;
    int digits = t[i] != 0;
    for (size_t j = i; t[j]; j++) if (t[j] < '0' || t[j] > '9') digits = 0;
    if (digits) {
        errno = 0;
        char *end;
        long long x = strtoll(t, &end, 10);
        if (errno == 0 && *end == 0) {
            *out = (int64_t)x;
            return 1;
        }
    }
    return redu_json_int64(v, out);
}

static void parse_event(redu__arena *a, const redu_json *v, redu_audit_event *ev) {
    ev->json = v;
    if (!redu__json_is_obj(v)) return;
    ev->has_seq = exact_int(redu_json_get(v, "seq"), &ev->seq);
    ev->withheld = redu__get_str(a, v, "withheld");
    ev->has_t_ns = exact_int(redu_json_get(v, "t_ns"), &ev->t_ns);
    ev->has_mono_ns = exact_int(redu_json_get(v, "mono_ns"), &ev->mono_ns);
    ev->sandbox_id = redu__get_str(a, v, "sandbox_id");
    ev->source = redu__get_str(a, v, "source");
    ev->kind = redu__get_str(a, v, "kind");
    ev->trust = redu__get_str(a, v, "trust");
    ev->data = redu_json_get(v, "data");
    ev->prev = redu__get_str(a, v, "prev");
    ev->h = redu__get_str(a, v, "h");
    ev->at = redu__get_str(a, v, "at");
    ev->has_bytes = exact_int(redu_json_get(v, "bytes"), &ev->bytes);
}

static redu_error *check_options(const redu_audit_log_options *o) {
    if (!o) return NULL;
    if (o->since.set && o->since.value < 0) return redu__invalid("since must be a whole number of 0 or more.");
    if (o->limit.set && o->limit.value < 1) return redu__invalid("limit must be a whole number of 1 or more.");
    if (o->kind && o->kinds) return redu__invalid("Give kind or kinds, not both.");
    int bad_kinds = o->kind ? !*o->kind : o->kinds ? o->kinds_count == 0 : o->kinds_count != 0;
    for (size_t i = 0; !bad_kinds && o->kinds && i < o->kinds_count; i++)
        if (!o->kinds[i] || !*o->kinds[i]) bad_kinds = 1;
    if (bad_kinds) return redu__invalid("kind must be a kind, or a list of kinds, each a non-empty string.");
    return NULL;
}

/* The audit log's path and query: since always, limit and kind when given. */
static char *audit_path(const char *id, const redu_audit_log_options *o, int64_t since) {
    char *base = redu__path("/v1/sandboxes/%s/audit", id);
    redu__buf b;
    redu__buf_init(&b);
    redu__buf_puts(&b, base);
    free(base);
    redu__buf_printf(&b, "?since=%lld", (long long)since);
    if (o && o->limit.set) redu__buf_printf(&b, "&limit=%lld", (long long)o->limit.value);
    if (o && (o->kind || o->kinds)) {
        redu__buf kinds;
        redu__buf_init(&kinds);
        if (o->kind) redu__buf_puts(&kinds, o->kind);
        for (size_t i = 0; o->kinds && i < o->kinds_count; i++) {
            if (i) redu__buf_puts(&kinds, ",");
            redu__buf_puts(&kinds, o->kinds[i]);
        }
        redu__buf_puts(&b, "&kind=");
        redu__buf_encode(&b, kinds.data);
        redu__buf_free(&kinds);
    }
    return redu__buf_take(&b);
}

static redu_error *audit_log(redu_client *c, const char *id, const redu_audit_log_options *o, int64_t since,
                             redu_audit_log_page **out) {
    *out = NULL;
    char *path = audit_path(id, o, since);
    redu__resp *r;
    redu_error *e = redu__read(c, path, "the audit log", NULL, &r);
    if (e) { free(path); return e; }
    const char *const *raw = NULL;
    long n = r->status == 200 ? redu__audit_event_texts(r->arena, r->body, r->len, &raw) : -1;
    const redu_json *events = redu_json_get(r->json, "events");
    const redu_json *next = redu_json_get(r->json, "next_since");
    int64_t next_since = 0;
    if (r->status != 200 || !redu__json_is_obj(r->json) || !redu__json_is_arr(events) || !redu__json_is_num(next) ||
        n < 0 || (size_t)n != events->n) {
        e = redu__unexpected(r, "GET", path, "the audit log");
        redu__resp_free(r);
        free(path);
        return e;
    }
    if (!exact_int(next, &next_since)) {
        double d = redu_json_number(next);
        next_since = d >= 9.2e18 ? INT64_MAX : d <= -9.2e18 ? INT64_MIN : (int64_t)d;
    }
    free(path);
    redu__arena *a = r->arena;
    redu_audit_log_page *p = redu__result_in(a, sizeof *p);
    redu_audit_event *evs = redu__alloc(a, (events->n ? events->n : 1) * sizeof *evs);
    for (size_t i = 0; i < events->n; i++) parse_event(a, events->items[i], &evs[i]);
    p->events = evs;
    p->raw = raw;
    p->count = events->n;
    p->next_since = next_since;
    p->more = redu_json_bool(redu_json_get(r->json, "more"));
    p->json = r->json;
    redu__resp_release(r);
    *out = p;
    return NULL;
}

redu_error *redu_sandboxes_audit_log(redu_client *c, const char *id, const redu_audit_log_options *o,
                                     redu_audit_log_page **out) {
    *out = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (!e) e = check_options(o);
    if (e) return e;
    return audit_log(c, id, o, o && o->since.set ? o->since.value : 0, out);
}

/* ---- the log page after page --------------------------------------------------------------------------------------- */

struct redu_audit_events {
    redu_client *c;
    char *id;
    redu_audit_log_options o;           /* its kind and kinds copied (in `kinds`) */
    char **kinds;
    int64_t since;                      /* where the page held was asked from */
    redu_audit_log_page *page;
    size_t i;
    int done;
};

redu_error *redu_sandboxes_audit_events(redu_client *c, const char *id, const redu_audit_log_options *o,
                                        redu_audit_events **out) {
    *out = NULL;
    redu_error *e = redu__check_seg(id, "id");
    if (!e) e = check_options(o);
    if (e) return e;
    redu_audit_events *it = calloc(1, sizeof *it);
    if (!it) abort();
    it->c = c;
    it->id = strdup(id);
    if (!it->id) abort();
    if (o) {
        it->o = *o;
        size_t n = o->kind ? 1 : o->kinds ? o->kinds_count : 0;
        if (n) {
            it->kinds = calloc(n, sizeof *it->kinds);
            if (!it->kinds) abort();
            for (size_t i = 0; i < n; i++) {
                it->kinds[i] = strdup(o->kind ? o->kind : o->kinds[i]);
                if (!it->kinds[i]) abort();
            }
        }
        it->o.kind = NULL;
        it->o.kinds = (const char *const *)it->kinds;
        it->o.kinds_count = n;
    }
    it->since = o && o->since.set ? o->since.value : 0;
    *out = it;
    return NULL;
}

redu_error *redu_audit_events_next(redu_audit_events *it, redu_audit_entry **out) {
    *out = NULL;
    for (;;) {
        if (it->done) return NULL;
        if (!it->page) {
            redu_error *e = audit_log(it->c, it->id, &it->o, it->since, &it->page);
            if (e) return e;
            it->i = 0;
        }
        while (it->i < it->page->count) {
            const redu_audit_event *ev = &it->page->events[it->i];
            const char *raw = it->page->raw[it->i];
            it->i++;
            /* an event at or before where this page was asked from is never given again */
            if (ev->has_seq && ev->seq <= it->since) continue;
            redu__arena *a;
            redu_audit_entry *en = redu__result_new(sizeof *en, &a);
            en->raw = redu__strdup(a, raw);
            const redu_json *v = redu__json_parse(a, en->raw, strlen(en->raw));
            if (v) parse_event(a, v, &en->event);
            *out = en;
            return NULL;
        }
        /* the no-loop guard: asking again from where we stand would answer the same page forever */
        if (!it->page->more || !(it->page->next_since > it->since)) it->done = 1;
        else it->since = it->page->next_since;
        redu_free(it->page);
        it->page = NULL;
    }
}

void redu_audit_events_free(redu_audit_events *it) {
    if (!it) return;
    redu_free(it->page);
    for (size_t i = 0; it->kinds && i < it->o.kinds_count; i++) free(it->kinds[i]);
    free(it->kinds);
    free(it->id);
    free(it);
}
