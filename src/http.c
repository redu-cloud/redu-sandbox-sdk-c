/* The client and its HTTP transport (libcurl): one exchange, rate-limit retries, reads, and command starts. */
#include "internal.h"

#include <curl/curl.h>
#include <strings.h>

/* The longest Retry-After this client waits out by itself, in seconds; a longer one is handed to the caller. */
#define MAX_RETRY_AFTER_S 60

/* A kept connection to the API is closed after this long idle: 15 s before the API's edge closes one (90 s), so a request
 * never goes out on a connection the edge is closing. */
#define API_IDLE_S 75

static pthread_once_t global_once = PTHREAD_ONCE_INIT;
static void global_init(void) { curl_global_init(CURL_GLOBAL_DEFAULT); }

static const char *env(const char *name) {
    const char *v = getenv(name);
    return v && *v ? v : NULL;
}

/* Whether a value can go in a header: no control character (a line break would start another header). */
static int header_ok(const char *v) {
    for (const unsigned char *p = (const unsigned char *)v; *p; p++)
        if ((*p < 0x20 && *p != '\t') || *p == 0x7f) return 0;
    return 1;
}

static char *xstrdup(const char *s) {
    if (!s) return NULL;
    char *p = strdup(s);
    if (!p) abort();
    return p;
}

static void share_lock(CURL *h, curl_lock_data data, curl_lock_access access, void *user) {
    (void)h;
    (void)access;
    redu_client *c = user;
    pthread_mutex_lock(&c->locks[(unsigned)data % 8]);
}

static void share_unlock(CURL *h, curl_lock_data data, void *user) {
    (void)h;
    redu_client *c = user;
    pthread_mutex_unlock(&c->locks[(unsigned)data % 8]);
}

/* Whether REDU_DIRECT says off: 0, false, off or no, in any case, spaces around it ignored. */
static int direct_env_off(void) {
    const char *v = env("REDU_DIRECT");
    if (!v) return 0;
    while (*v == ' ' || *v == '\t' || *v == '\n' || *v == '\r') v++;
    size_t n = strlen(v);
    while (n && (v[n - 1] == ' ' || v[n - 1] == '\t' || v[n - 1] == '\n' || v[n - 1] == '\r')) n--;
    static const char *const off[] = {"0", "false", "off", "no"};
    for (size_t i = 0; i < sizeof off / sizeof *off; i++)
        if (n == strlen(off[i]) && !strncasecmp(v, off[i], n)) return 1;
    return 0;
}

redu_error *redu_client_new(const redu_client_options *o, redu_client **out) {
    redu_client_options none;
    memset(&none, 0, sizeof none);
    if (!o) o = &none;
    if (!out) return redu__invalid("out must not be NULL.");
    *out = NULL;
    if (o->api_key && (o->token || o->token_fn)) return redu__invalid("Give api_key or token, not both.");
    if (o->token && o->token_fn) return redu__invalid("Give token or token_fn, not both.");
    if (o->token && !*o->token) return redu__invalid("token must be a non-empty string, or give token_fn.");
    const char *key = NULL;
    if (!o->token && !o->token_fn) {
        key = o->api_key ? o->api_key : env("REDU_API_KEY");
        if (!key || !*key) return redu__invalid("No credential: give api_key or token, or set REDU_API_KEY.");
    }
    if ((key && !header_ok(key)) || (o->token && !header_ok(o->token)) || (o->user_agent && !header_ok(o->user_agent)))
        return redu__invalid("api_key, token and user_agent must not contain control characters.");
    if (o->request_timeout_ms.set && o->request_timeout_ms.value < 0)
        return redu__invalid("request_timeout_ms must be a number of 0 or more.");
    if (o->poll_interval_ms.set && o->poll_interval_ms.value < 0)
        return redu__invalid("poll_interval_ms must be a number of 0 or more.");
    if (o->max_rate_limit_retries.set && o->max_rate_limit_retries.value < 0)
        return redu__invalid("max_rate_limit_retries must be a number of 0 or more.");
    pthread_once(&global_once, global_init);

    redu_client *c = calloc(1, sizeof *c);
    if (!c) abort();
    const char *base = o->base_url ? o->base_url : env("REDU_API_BASE") ? env("REDU_API_BASE") : REDU_DEFAULT_BASE_URL;
    c->base_url = xstrdup(base);
    size_t bl = strlen(c->base_url);
    while (bl > 0 && c->base_url[bl - 1] == '/') c->base_url[--bl] = 0;
    c->api_key = xstrdup(key);
    c->token = xstrdup(o->token);
    c->token_fn = o->token_fn;
    c->token_ctx = o->token_ctx;
    c->request_timeout_ms = o->request_timeout_ms.set ? o->request_timeout_ms.value : 120000;
    c->poll_interval_ms = o->poll_interval_ms.set ? o->poll_interval_ms.value : 5000;
    c->max_rate_limit_retries = o->max_rate_limit_retries.set ? o->max_rate_limit_retries.value : 2;
    if (o->user_agent) {
        c->user_agent = xstrdup(o->user_agent);
    } else {
        c->user_agent = xstrdup("redu-sandbox-sdk-c/" REDU_SDK_VERSION);
    }
    c->direct_on = o->direct.set ? o->direct.value != 0 : !direct_env_off();
    for (int i = 0; i < 8; i++) pthread_mutex_init(&c->locks[i], NULL);
    pthread_mutex_init(&c->pool_lock, NULL);
    CURLSH *sh = curl_share_init();
    curl_share_setopt(sh, CURLSHOPT_LOCKFUNC, share_lock);
    curl_share_setopt(sh, CURLSHOPT_UNLOCKFUNC, share_unlock);
    curl_share_setopt(sh, CURLSHOPT_USERDATA, c);
    curl_share_setopt(sh, CURLSHOPT_SHARE, CURL_LOCK_DATA_DNS);
    curl_share_setopt(sh, CURLSHOPT_SHARE, CURL_LOCK_DATA_SSL_SESSION);
    curl_share_setopt(sh, CURLSHOPT_SHARE, CURL_LOCK_DATA_CONNECT);
    c->share = sh;
    *out = c;
    return NULL;
}

void redu_client_free(redu_client *c) {
    if (!c) return;
    for (int i = 0; i < c->pool_n; i++) curl_easy_cleanup(c->pool[i]);
    curl_share_cleanup(c->share);
    redu__direct_free(c);
    for (int i = 0; i < 8; i++) pthread_mutex_destroy(&c->locks[i]);
    pthread_mutex_destroy(&c->pool_lock);
    free(c->base_url);
    if (c->api_key) memset(c->api_key, 0, strlen(c->api_key));
    free(c->api_key);
    if (c->token) memset(c->token, 0, strlen(c->token));
    free(c->token);
    free(c->user_agent);
    free(c);
}

const char *redu_client_base_url(const redu_client *c) { return c ? c->base_url : NULL; }

static CURL *take_handle(redu_client *c) {
    CURL *h = NULL;
    pthread_mutex_lock(&c->pool_lock);
    if (c->pool_n > 0) h = c->pool[--c->pool_n];
    pthread_mutex_unlock(&c->pool_lock);
    if (h) {
        curl_easy_reset(h);
    } else {
        h = curl_easy_init();
        if (!h) abort();
    }
    return h;
}

static void give_handle(redu_client *c, CURL *h) {
    pthread_mutex_lock(&c->pool_lock);
    if (c->pool_n < (int)(sizeof c->pool / sizeof *c->pool)) {
        c->pool[c->pool_n++] = h;
        h = NULL;
    }
    pthread_mutex_unlock(&c->pool_lock);
    if (h) curl_easy_cleanup(h);
}

typedef struct sink {
    redu__buf body;
    redu__resp *resp;
    int sends;      /* how many times the request was about to go out */
    int may_repeat; /* a read: libcurl may send it again by itself */
} sink;

#if LIBCURL_VERSION_NUM >= 0x075000
/* libcurl sends a request again by itself when a kept connection closed before any answer came. A read changes nothing,
 * but any other request is repeated only by this client's own rules (a create sent twice makes two sandboxes), so its
 * second send is refused and the call ends with network_error, as a lost answer does. */
static int on_prereq(void *user, char *ip, char *local_ip, int port, int local_port) {
    (void)ip;
    (void)local_ip;
    (void)port;
    (void)local_port;
    sink *s = user;
    if (s->sends++ > 0 && !s->may_repeat) return CURL_PREREQFUNC_ABORT;
    return CURL_PREREQFUNC_OK;
}
#endif

static size_t on_body(char *p, size_t size, size_t n, void *user) {
    sink *s = user;
    redu__buf_put(&s->body, p, size * n);
    return size * n;
}

static size_t on_header(char *p, size_t size, size_t n, void *user) {
    sink *s = user;
    size_t len = size * n;
    const char *colon = memchr(p, ':', len);
    if (!colon) {
        /* a status line: a new answer (a redirect or a 100 Continue) starts, so forget the headers kept so far */
        if (len >= 5 && strncmp(p, "HTTP/", 5) == 0) {
            s->resp->content_type = s->resp->content_range = s->resp->retry_after = NULL;
        }
        return len;
    }
    size_t kn = (size_t)(colon - p);
    const char *v = colon + 1;
    size_t vn = len - kn - 1;
    while (vn && (*v == ' ' || *v == '\t')) { v++; vn--; }
    while (vn && (v[vn - 1] == '\r' || v[vn - 1] == '\n' || v[vn - 1] == ' ')) vn--;
    const char **slot = NULL;
    if (kn == 12 && !strncasecmp(p, "content-type", kn)) slot = &s->resp->content_type;
    else if (kn == 13 && !strncasecmp(p, "content-range", kn)) slot = &s->resp->content_range;
    else if (kn == 11 && !strncasecmp(p, "retry-after", kn)) slot = &s->resp->retry_after;
    if (slot) *slot = redu__strndup(s->resp->arena, v, vn);
    return len;
}

void redu__resp_free(redu__resp *r) {
    if (!r) return;
    redu__arena_free(r->arena);
    free(r);
}

redu__arena *redu__resp_release(redu__resp *r) {
    redu__arena *a = r->arena;
    free(r);
    return a;
}

/* A URL's scheme and host (curl_free both), or 0 when it is not one. */
static int url_parts(const char *url, char **scheme, char **host) {
    *scheme = *host = NULL;
    CURLU *u = curl_url();
    int ok = u && curl_url_set(u, CURLUPART_URL, url, 0) == CURLUE_OK &&
             curl_url_get(u, CURLUPART_SCHEME, scheme, 0) == CURLUE_OK &&
             curl_url_get(u, CURLUPART_HOST, host, 0) == CURLUE_OK;
    curl_url_cleanup(u);
    if (!ok) {
        curl_free(*scheme);
        curl_free(*host);
        *scheme = *host = NULL;
    }
    return ok;
}

/* The redirect this client follows: only to the same host, over http or https, so the credential never goes anywhere
 * else; a 303, and a 301 or 302 of a GET or HEAD, as a GET without a body; a 307 or 308 as it was sent. NULL: the answer
 * is taken as it came. */
static char *redirect_of(const char *from, const char *method, long status, const char *to, const char **next_method,
                         int *keep_body) {
    if (!to || !(status == 301 || status == 302 || status == 303 || status == 307 || status == 308)) return NULL;
    int get = !strcmp(method, "GET") || !strcmp(method, "HEAD");
    if ((status == 301 || status == 302) && !get) return NULL;
    char *fs, *fh, *ts, *th;
    if (!url_parts(from, &fs, &fh)) return NULL;
    char *next = NULL;
    if (url_parts(to, &ts, &th)) {
        int web = !strcasecmp(ts, "http") || !strcasecmp(ts, "https");
        if (web && !strcasecmp(fh, th)) next = xstrdup(to);
        curl_free(ts);
        curl_free(th);
    }
    curl_free(fs);
    curl_free(fh);
    if (!next) return NULL;
    if (status == 307 || status == 308) {
        *next_method = method;
        *keep_body = 1;
    } else {
        *next_method = !strcmp(method, "HEAD") ? "HEAD" : "GET";
        *keep_body = 0;
    }
    return next;
}

#define MAX_REDIRECTS 3

/* One HTTP exchange at url, its answer into r; *location gets where a redirect points (malloc'd), when asked. */
static CURLcode perform(redu_client *c, const char *url, const char *method, const redu__req *req, int with_body,
                        const char *auth, int64_t timeout, redu__resp *r, char **location) {
    sink s;
    memset(&s, 0, sizeof s);
    redu__buf_init(&s.body);
    s.resp = r;
    s.may_repeat = !strcmp(method, "GET") || !strcmp(method, "HEAD");
    const void *body = !with_body ? NULL : req->has_raw_body ? req->raw_body : req->json_body;
    size_t blen = !body ? 0 : req->has_raw_body ? req->raw_len : strlen(req->json_body);

    struct curl_slist *hl = NULL;
    hl = curl_slist_append(hl, req->raw ? "accept: application/octet-stream, application/json" : "accept: application/json");
    redu__buf hb;
    redu__buf_init(&hb);
    redu__buf_printf(&hb, "user-agent: %s", c->user_agent);
    hl = curl_slist_append(hl, hb.data);
    hl = curl_slist_append(hl, auth);
    if (req->idempotency_key) {
        hb.len = 0;
        redu__buf_printf(&hb, "idempotency-key: %s", req->idempotency_key);
        hl = curl_slist_append(hl, hb.data);
    }
    if (req->range) {
        hb.len = 0;
        redu__buf_printf(&hb, "range: %s", req->range);
        hl = curl_slist_append(hl, hb.data);
    }
    redu__buf_free(&hb);
    if (body && req->has_raw_body) hl = curl_slist_append(hl, "content-type: application/octet-stream");
    else if (body) hl = curl_slist_append(hl, "content-type: application/json");
    hl = curl_slist_append(hl, "expect:");

    CURL *h = take_handle(c);
    curl_easy_setopt(h, CURLOPT_URL, url);
    curl_easy_setopt(h, CURLOPT_HTTPHEADER, hl);
    curl_easy_setopt(h, CURLOPT_SHARE, c->share);
    curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(h, CURLOPT_TCP_KEEPALIVE, 1L);
#if LIBCURL_VERSION_NUM >= 0x074100
    curl_easy_setopt(h, CURLOPT_MAXAGE_CONN, (long)API_IDLE_S);
#endif
#if LIBCURL_VERSION_NUM >= 0x075000
    curl_easy_setopt(h, CURLOPT_PREREQFUNCTION, on_prereq);
    curl_easy_setopt(h, CURLOPT_PREREQDATA, &s);
#endif
    curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, on_body);
    curl_easy_setopt(h, CURLOPT_WRITEDATA, &s);
    curl_easy_setopt(h, CURLOPT_HEADERFUNCTION, on_header);
    curl_easy_setopt(h, CURLOPT_HEADERDATA, &s);
    if (timeout > 0) curl_easy_setopt(h, CURLOPT_TIMEOUT_MS, (long)timeout);
    if (!strcmp(method, "GET")) {
        curl_easy_setopt(h, CURLOPT_HTTPGET, 1L);
    } else if (!strcmp(method, "HEAD")) {
        curl_easy_setopt(h, CURLOPT_NOBODY, 1L);
    } else if (!strcmp(method, "POST")) {
        curl_easy_setopt(h, CURLOPT_POST, 1L);
        curl_easy_setopt(h, CURLOPT_POSTFIELDS, body ? body : "");
        curl_easy_setopt(h, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)blen);
    } else {
        curl_easy_setopt(h, CURLOPT_CUSTOMREQUEST, method);
        if (body) {
            curl_easy_setopt(h, CURLOPT_POSTFIELDS, body);
            curl_easy_setopt(h, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)blen);
        }
    }
    CURLcode rc = curl_easy_perform(h);
    long status = 0;
    if (rc == CURLE_OK) {
        curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &status);
        if (location) {
            char *to = NULL;
            curl_easy_getinfo(h, CURLINFO_REDIRECT_URL, &to);
            *location = to ? xstrdup(to) : NULL;
        }
    }
    give_handle(c, h);
    curl_slist_free_all(hl);
    r->status = (int)status;
    r->len = s.body.len;
    r->body = redu__strndup(r->arena, s.body.data ? s.body.data : "", s.body.len);
    redu__buf_free(&s.body);
    return rc;
}

redu_error *redu__once(redu_client *c, const char *method, const char *path, const redu__req *req, redu__resp **out) {
    static const redu__req none;
    if (!req) req = &none;
    *out = NULL;
    if (req->idempotency_key && !header_ok(req->idempotency_key))
        return redu__invalid("idempotency_key must not contain control characters.");
    char *auth = NULL;
    if (c->api_key) {
        auth = malloc(strlen(c->api_key) + 32);
        if (!auth) abort();
        sprintf(auth, "x-api-key: %s", c->api_key);
    } else {
        const char *tok = c->token ? c->token : c->token_fn ? c->token_fn(c->token_ctx) : NULL;
        if (!tok || !*tok) return redu__invalid("The token function returned no token.");
        if (!header_ok(tok)) return redu__invalid("The token must not contain control characters.");
        auth = malloc(strlen(tok) + 32);
        if (!auth) abort();
        sprintf(auth, "authorization: Bearer %s", tok);
    }
    int64_t timeout = req->timeout_ms > 0 ? req->timeout_ms : c->request_timeout_ms;
    redu__buf ub;
    redu__buf_init(&ub);
    redu__buf_puts(&ub, c->base_url);
    redu__buf_puts(&ub, path);
    char *url = redu__buf_take(&ub);
    const char *m = method;
    int with_body = 1;
    redu__resp *r = NULL;
    CURLcode rc;
    for (int hop = 0;; hop++) {
        r = calloc(1, sizeof *r);
        if (!r) abort();
        r->arena = redu__arena_new();
        char *location = NULL;
        rc = perform(c, url, m, req, with_body, auth, timeout, r, hop < MAX_REDIRECTS ? &location : NULL);
        const char *next_method = m;
        int keep_body = 1;
        char *next = rc == CURLE_OK ? redirect_of(url, m, r->status, location, &next_method, &keep_body) : NULL;
        free(location);
        if (!next) break;
        redu__resp_free(r);
        free(url);
        url = next;
        m = next_method;
        with_body = with_body && keep_body;
    }
    free(url);
    memset(auth, 0, strlen(auth));
    free(auth);

    if (rc != CURLE_OK) {
        redu__resp_free(r);
        redu_error *e = rc == CURLE_OPERATION_TIMEDOUT
            ? redu__errorf(0, "network_error", "No answer from redu within %lld s.", (long long)((timeout + 500) / 1000))
            : redu__errorf(0, "network_error", "The connection to redu failed before an answer came back.");
        redu__error_set_where(e, method, path);
        return e;
    }
    if (r->status >= 400) {
        redu_error *e = redu__error_from_answer(r, method, path);
        redu__resp_free(r);
        return e;
    }
    if (!req->raw && r->len > 0) {
        r->json = redu__json_parse(r->arena, r->body, r->len);
        if (!r->json) {
            redu_error *e = redu__errorf(r->status, "unexpected_answer",
                                         "redu answered HTTP %d with a body that is not JSON.", r->status);
            redu__error_set_where(e, method, path);
            redu__resp_free(r);
            return e;
        }
    }
    *out = r;
    return NULL;
}

redu_error *redu__request(redu_client *c, const char *method, const char *path, const redu__req *req,
                          redu__resp **out) {
    for (int64_t attempt = 0;; attempt++) {
        redu_error *e = redu__once(c, method, path, req, out);
        if (!e) return NULL;
        if (e->status != 429 || !redu__code_is(e, "rate_limited") || attempt >= c->max_rate_limit_retries) return e;
        double wait_s = e->has_retry_after_s ? e->retry_after_s : (double)c->poll_interval_ms / 1000.0;
        if (wait_s > MAX_RETRY_AFTER_S) return e;
        redu_free(e);
        redu__sleep_ms((int64_t)(wait_s * 1000));
    }
}

int redu__is_pending(const redu_json *b) {
    if (!redu__json_is_obj(b)) return 0;
    const redu_json *st = redu_json_get(b, "status");
    return st && st->type == REDU_JSON_STRING && !strcmp(st->text, "pending") &&
           redu__json_is_str(redu_json_get(b, "workflow_id")) && !redu__json_has(b, "id") &&
           !redu__json_has(b, "exit_code");
}

static int is_busy_read(const redu_error *e) { return e->status == 429 && redu__code_is(e, "sandbox_busy"); }
static int is_log_reads_busy(const redu_error *e) { return e->status == 429 && redu__code_is(e, "too_many_log_reads"); }

redu_error *redu__read(redu_client *c, const char *path, const char *what, const redu__req *req, redu__resp **out) {
    const int attempts = 3;
    redu_error *last = NULL;
    for (int i = 0; i < attempts; i++) {
        if (i > 0) {
            int64_t after = last && is_log_reads_busy(last) && last->has_retry_after_s
                ? (int64_t)(last->retry_after_s * 1000) : 0;
            redu__sleep_ms(c->poll_interval_ms > after ? c->poll_interval_ms : after);
        }
        redu__resp *r;
        redu_error *e = redu__request(c, "GET", path, req, &r);
        if (!e) {
            if (r->status == 202 && redu__is_pending(r->json)) {
                redu_free(last);
                last = redu__errorf(202, "still_pending", "redu had no answer for %s after %d tries.", what, attempts);
                redu__error_set_hint(last, "The sandbox service is slow right now. Try again in a minute.");
                redu__error_set_where(last, "GET", path);
                redu__error_set_workflow(last, redu__get_str(r->arena, r->json, "workflow_id"));
                redu__resp_free(r);
                continue;
            }
            redu_free(last);
            *out = r;
            return NULL;
        }
        if (redu__is_no_answer(e) || is_busy_read(e) || is_log_reads_busy(e)) {
            redu_free(last);
            last = e;
            continue;
        }
        redu_free(last);
        return e;
    }
    *out = NULL;
    return last;
}

/* ---- command starts: exec and start_command ---------------------------------------------------------------------- */

static int ran_nothing_key_bound(const redu_error *e) {
    return redu__code_is(e, "exec_not_started") || redu__code_is(e, "sandbox_busy");
}

static int run_outcome_ran_nothing(const redu_error *e) {
    return ran_nothing_key_bound(e) || redu__code_is(e, "sandbox_not_running");
}

redu_error *redu__keyed(redu_client *c, const char *path, const char *body, const redu_exec_options *opts,
                        const char *what, const char *method, redu__accept_fn accept, redu__resp **out,
                        char **key_out, int *attempts_out) {
    *out = NULL;
    *key_out = NULL;
    int own_key = opts && opts->idempotency_key != NULL;
    if (own_key && !*opts->idempotency_key) return redu__invalid("idempotency_key must be a non-empty string.");
    char *key = own_key ? xstrdup(opts->idempotency_key) : redu__new_key();
    int64_t max_attempts = opts && opts->max_attempts.set ? opts->max_attempts.value : 4;
    if (max_attempts < 1) max_attempts = 1;
    int may_have_started = 0, outcome_unknown_seen = 0, renewed = 0;
    redu_error *last = NULL;
    redu__req req;
    memset(&req, 0, sizeof req);
    req.json_body = body;

    for (int attempt = 1; attempt <= max_attempts; attempt++) {
        req.idempotency_key = key;
        redu__resp *r = NULL;
        redu_error *e = redu__request(c, "POST", path, &req, &r);
        if (e) {
            /* A 2xx whose body is not JSON got through, so the command may have run: the same as a lost answer. */
            int got_through = e->status >= 200 && e->status < 300;
            if (redu__is_no_answer(e) || got_through) {
                may_have_started = 1;
                redu__error_set_ran(e, REDU_RAN_UNKNOWN, key);
                redu_free(last);
                last = e;
                if (attempt < max_attempts) redu__sleep_ms(c->poll_interval_ms);
                continue;
            }
            if (redu__code_is(e, "exec_outcome_unknown")) {
                /* A run can end this way, and the route can lose sight of a run that goes on: one repeat with the key
                 * tells the two apart. */
                redu__error_set_ran(e, REDU_RAN_UNKNOWN, key);
                redu_free(last);
                last = e;
                if (outcome_unknown_seen) { free(key); return last; }
                outcome_unknown_seen = 1;
                may_have_started = 1;
                continue;
            }
            if (redu__code_is(e, "exec_result_lost")) {
                redu__error_set_ran(e, REDU_RAN_YES, key);
                redu_free(last);
                free(key);
                return e;
            }
            if (ran_nothing_key_bound(e)) {
                /* The key's own run ran nothing, and keeps this answer about a day. */
                if (!own_key && !renewed && attempt < max_attempts) {
                    renewed = 1;
                    redu__error_set_ran(e, REDU_RAN_NO, key);
                    free(key);
                    key = redu__new_key();
                    may_have_started = 0;
                    outcome_unknown_seen = 0;
                    redu_free(last);
                    last = e;
                    redu__sleep_ms(c->poll_interval_ms);
                    continue;
                }
                redu__error_set_ran(e, REDU_RAN_NO, key);
                redu_free(last);
                free(key);
                return e;
            }
            /* A refusal. After a request whose answer was lost, only a run's own outcome says nothing ran. */
            redu__error_set_ran(e, may_have_started && !run_outcome_ran_nothing(e) ? REDU_RAN_UNKNOWN : REDU_RAN_NO, key);
            redu_free(last);
            free(key);
            return e;
        }
        if (accept(r)) {
            redu_free(last);
            *out = r;
            *key_out = key;
            if (attempts_out) *attempts_out = attempt;
            return NULL;
        }
        if (r->status == 202 && redu__is_pending(r->json)) {
            may_have_started = 1;
            redu_free(last);
            last = redu__error_new(202, "still_pending", redu__get_str(r->arena, r->json, "message"), NULL);
            redu__error_set_where(last, "POST", path);
            redu__error_set_workflow(last, redu__get_str(r->arena, r->json, "workflow_id"));
            redu__error_set_ran(last, REDU_RAN_UNKNOWN, key);
            char hint[512];
            snprintf(hint, sizeof hint,
                     "Call %s again with exactly the same command and idempotency_key \"%s\": that never runs it twice. "
                     "Check its effects before running it under a new key.", method, key);
            redu__error_set_hint(last, hint);
            redu__resp_free(r);
            continue;
        }
        redu_error *u = redu__unexpected(r, "POST", path, what);
        redu__error_set_ran(u, REDU_RAN_UNKNOWN, key);
        redu__resp_free(r);
        redu_free(last);
        free(key);
        return u;
    }
    free(key);
    return last;
}

/* ---- capabilities and any route ---------------------------------------------------------------------------------- */

redu_error *redu_capabilities(redu_client *c, redu_json **out) {
    *out = NULL;
    redu__resp *r;
    redu_error *e = redu__request(c, "GET", "/v1/capabilities", NULL, &r);
    if (e) return e;
    if (!redu__json_is_obj(r->json)) {
        r->json = redu__json_parse(r->arena, "{}", 2);
    }
    redu_json *v = r->json;
    /* the JSON lives in the answer's arena: make that arena the result's */
    redu_json *res = redu__result_in(r->arena, sizeof *res);
    *res = *v;
    redu__resp_release(r);
    *out = res;
    return NULL;
}

redu_error *redu_sandboxes_enabled(redu_client *c, int *enabled) {
    *enabled = 0;
    redu_json *caps;
    redu_error *e = redu_capabilities(c, &caps);
    if (e) return e;
    *enabled = redu_json_bool(redu_json_get(redu_json_get(caps, "sandboxes"), "enabled"));
    redu_free(caps);
    return NULL;
}

redu_error *redu_request(redu_client *c, const char *method, const char *path, const char *json_body,
                         redu_response **out) {
    *out = NULL;
    if (!method || !path || path[0] != '/') return redu__invalid("path must start with /.");
    redu__req req;
    memset(&req, 0, sizeof req);
    req.json_body = json_body;
    redu__resp *r;
    redu_error *e = redu__request(c, method, path, &req, &r);
    if (e) return e;
    redu_response *res = redu__result_in(r->arena, sizeof *res);
    res->status = r->status;
    res->body = r->body;
    res->len = r->len;
    res->json = r->json;
    redu__resp_release(r);
    *out = res;
    return NULL;
}
